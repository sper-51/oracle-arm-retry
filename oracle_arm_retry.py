#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Oracle Cloud 大阪 Always Free ARM 实例安全自动重试脚本（Windows 本地运行）。

固定目标（不要改大，否则可能超出 Always Free 免费额度）：
  区域 ap-osaka-1 / VM.Standard.A1.Flex / 2 OCPU / 12 GB /
  Canonical Ubuntu 24.04 Minimal aarch64 / 100 GB 启动卷 / 公网 IPv4

安全原则：
  - 只读取本机 ~/.oci/config 和用户确认的 API 私钥路径，绝不打印私钥内容。
  - 只读取 SSH 公钥（.pub）写入实例 metadata，绝不读取 SSH 私钥。
  - 创建前检查已有 A1 / 同名实例，有则停止，避免重复创建。
  - 只对“没容量 / 限流 / 网络超时 / 服务端临时错误”重试；
    认证、限额、参数错误立即停止。
"""

from __future__ import annotations

import argparse
import configparser
import json
import os
import random
import re
import shutil
import sys
import time
import webbrowser
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

# ---------------------------------------------------------------------------
# 固定目标配置
# ---------------------------------------------------------------------------
REGION = "ap-osaka-1"
INSTANCE_NAME = "osaka-arm-01"
SHAPE = "VM.Standard.A1.Flex"
OCPUS = 2
MEMORY_GB = 12
BOOT_VOLUME_GB = 100
VCN_NAME = "vcn-20261226-1836"
SUBNET_NAME = "public subnet-vcn-20261226-1836"
IMAGE_OS = "Canonical Ubuntu"
IMAGE_OS_VERSION = "24.04 Minimal aarch64"
IMAGE_OS_VERSION_FALLBACKS = ("24.04 Minimal aarch64", "24.04 Minimal", "24.04")
SSH_USERNAME = "ubuntu"
CONSOLE_URL = "https://cloud.oracle.com/compute/instances?region=ap-osaka-1"

SCRIPT_DIR = Path(__file__).resolve().parent
RETRY_CONFIG_PATH = SCRIPT_DIR / "retry_config.json"
SUCCESS_PATH = SCRIPT_DIR / "success.json"
LOG_DIR = SCRIPT_DIR / "logs"
LOG_PATH = LOG_DIR / "retry.log"
LOCK_PATH = SCRIPT_DIR / ".retry.lock"

try:
    from zoneinfo import ZoneInfo

    TZ_SHANGHAI = ZoneInfo("Asia/Shanghai")
except Exception:  # pragma: no cover - 老系统兜底
    TZ_SHANGHAI = timezone(timedelta(hours=8), name="Asia/Shanghai")


def now_shanghai() -> datetime:
    return datetime.now(TZ_SHANGHAI)


def ts() -> str:
    return now_shanghai().strftime("%Y-%m-%d %H:%M:%S")


class Logger:
    def __init__(self, log_path: Path = LOG_PATH):
        self.log_path = log_path
        self.attempt = 0
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass

    def log(self, message: str, attempt: Optional[int] = None) -> None:
        n = self.attempt if attempt is None else attempt
        prefix = f"[{ts()} Asia/Shanghai]"
        if n:
            prefix += f" [第 {n} 次尝试]"
        line = f"{prefix} {message}"
        print(line, flush=True)
        try:
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except Exception:
            pass


LOG = Logger()


def mask_ocid(value: Optional[str]) -> str:
    """OCID 打码：只保留前缀和末 4 位。"""
    if not value:
        return "(无)"
    text = str(value)
    if len(text) <= 14:
        return text[:4] + "***"
    return f"{text[:12]}...{text[-4:]}"


# ---------------------------------------------------------------------------
# 错误分类与等待时间（纯逻辑，可离线测试）
# ---------------------------------------------------------------------------
# kind: capacity / rate_limit / network / server / fatal
FATAL_HINTS = {
    "auth": "认证失败（401/403）。请检查 API key 是否已被删除、config 里的 user/tenancy/fingerprint 是否正确、"
    "私钥文件路径是否指向下载的 .pem。修正后重新运行；不要反复重试，失败次数过多可能触发账号保护。",
    "limit": "触发服务限额/配额（LimitExceeded）。这不是容量问题，重试不会成功。"
    "请到控制台 Governance > Limits, Quotas and Usage 查看 A1 的 OCPU/内存限额，"
    "并确认没有已有实例占用免费额度。",
    "param": "请求参数错误（400）。请把日志里的错误代码发给猫猫排查，不要自行改大规格重试。",
    "notfound": "资源未找到（404）。可能是 VCN/子网/镜像名称变化，或 config 里的 tenancy 不对。"
    "请确认控制台里大阪区域的 VCN 和子网名称与 README 一致。",
}


def classify_error(status: Optional[int], code: str, message: str) -> tuple[str, str]:
    """返回 (kind, 中文说明)。kind 决定是否重试。"""
    code_l = (code or "").lower()
    msg_l = (message or "").lower()
    blob = f"{code_l} {msg_l}"

    if status == 429 or "toomanyrequests" in code_l or "too many requests" in msg_l:
        return "rate_limit", "被 Oracle 限流（429），等待后重试。"
    if (
        "outofhostcapacity" in code_l
        or "out of host capacity" in msg_l
        or "out of capacity" in msg_l
        or "host capacity" in msg_l
    ):
        return "capacity", "大阪当前没有 Always Free A1 容量（Out of capacity），等待后重试。"
    if status in (401, 403) or "notauthenticated" in code_l or "notauthorized" in code_l:
        return "fatal", FATAL_HINTS["auth"]
    if "limitexceeded" in code_l or "quota" in code_l or "limit exceeded" in msg_l:
        return "fatal", FATAL_HINTS["limit"]
    if status == 404 or "notfound" in code_l:
        return "fatal", FATAL_HINTS["notfound"]
    if status == 400 or "invalidparameter" in code_l or "invalid parameter" in msg_l:
        return "fatal", FATAL_HINTS["param"]
    if status in (500, 502, 503, 504):
        return "server", f"Oracle 服务端临时错误（{status}），等待后重试。"
    if status is None:
        return "network", "网络超时或连接失败，等待后重试（下一次尝试前会先检查实例是否其实已创建）。"
    return "fatal", f"未预期的错误（status={status}, code={code}），已停止重试，请把日志发给猫猫排查。"


def wait_seconds(kind: str, rng: random.Random | None = None) -> int:
    """按错误类型给出等待秒数（含随机抖动）。"""
    r = rng or random
    if kind == "capacity":
        return int(300 + r.uniform(-30, 60))  # 约 5 分钟
    if kind == "rate_limit":
        return int(r.uniform(600, 900))  # 10-15 分钟
    if kind == "network":
        return int(300 + r.uniform(-30, 30))  # 约 5 分钟
    if kind == "server":
        return int(300 + r.uniform(-30, 60))
    return 0


def extract_error_info(exc: BaseException) -> tuple[Optional[int], str, str]:
    """从 OCI ServiceError 或普通异常中提取 status/code/message（鸭子类型，便于测试）。"""
    status = getattr(exc, "status", None)
    code = getattr(exc, "code", "") or ""
    message = getattr(exc, "message", "") or str(exc)
    # 网络类异常：requests / urllib3 / socket 超时等
    name = type(exc).__name__.lower()
    module = type(exc).__module__.lower()
    if status is None and any(
        k in name or k in module
        for k in ("timeout", "connection", "requestexception", "newconnection", "maxretry")
    ):
        return None, "NetworkError", message
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None
    return status, str(code), str(message)


# ---------------------------------------------------------------------------
# OCI config 解析 / 校验（纯逻辑）
# ---------------------------------------------------------------------------
REQUIRED_CONFIG_FIELDS = ("user", "fingerprint", "tenancy", "region", "key_file")
FINGERPRINT_RE = re.compile(r"^([0-9a-fA-F]{2}:){15}[0-9a-fA-F]{2}$")


def parse_config_preview(text: str) -> dict[str, str]:
    """解析控制台 Add API key 后显示的 config 预览文本，返回 DEFAULT 字段字典。"""
    parser = configparser.ConfigParser(interpolation=None)
    # 预览文本通常自带 [DEFAULT]；若用户漏粘了表头，自动补上。
    stripped = text.strip()
    if not stripped:
        raise ValueError("没有粘贴任何内容。")
    if "[DEFAULT]" not in stripped and "[" not in stripped.splitlines()[0]:
        stripped = "[DEFAULT]\n" + stripped
    try:
        parser.read_string(stripped)
    except configparser.Error as exc:
        raise ValueError(f"config 预览解析失败：{exc}") from exc
    section = "DEFAULT"
    if section not in parser:
        # 取第一个非 DEFAULT 段
        sections = parser.sections()
        if not sections:
            raise ValueError("config 预览里没有找到 [DEFAULT] 段。")
        section = sections[0]
    fields = {k.strip().lower(): v.strip() for k, v in parser[section].items()}
    return fields


def validate_config_fields(fields: dict[str, str]) -> list[str]:
    """返回问题列表；空列表表示通过。region 不在此强制（写入时会改成大阪）。"""
    problems: list[str] = []
    for name in ("user", "fingerprint", "tenancy"):
        if not fields.get(name):
            problems.append(f"缺少字段 {name}")
    fp = fields.get("fingerprint", "")
    if fp and not FINGERPRINT_RE.match(fp):
        problems.append("fingerprint 格式不对（应为 16 组冒号分隔的十六进制）")
    for name in ("user", "tenancy"):
        value = fields.get(name, "")
        if value and not value.startswith("ocid1."):
            problems.append(f"{name} 不像 OCID（应以 ocid1. 开头）")
    return problems


def render_config(fields: dict[str, str], key_file_path: Path) -> str:
    """生成写入 ~/.oci/config 的内容：强制 region=ap-osaka-1，key_file 指向确认过的 .pem。"""
    lines = [
        "[DEFAULT]",
        f"user={fields['user']}",
        f"fingerprint={fields['fingerprint']}",
        f"tenancy={fields['tenancy']}",
        f"region={REGION}",
        f"key_file={key_file_path}",
        "",
    ]
    return "\n".join(lines)


def read_existing_config(config_path: Path) -> Optional[dict[str, str]]:
    if not config_path.is_file():
        return None
    try:
        return parse_config_preview(config_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return None


# ---------------------------------------------------------------------------
# SSH 公钥校验（纯逻辑；只读 .pub，绝不读私钥）
# ---------------------------------------------------------------------------
SSH_PUBKEY_PREFIXES = ("ssh-rsa ", "ssh-ed25519 ", "ecdsa-sha2-", "sk-ssh-ed25519@", "sk-ecdsa-")


def validate_pubkey_text(text: str) -> str:
    """校验并返回单行公钥文本。"""
    lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
    if len(lines) != 1:
        raise ValueError("公钥文件应只有一行内容。")
    line = lines[0]
    if "PRIVATE KEY" in line:
        raise ValueError("这看起来是私钥文件！脚本只需要 .pub 公钥，请重新选择。")
    if not line.startswith(SSH_PUBKEY_PREFIXES):
        raise ValueError("公钥格式不对（应以 ssh-rsa / ssh-ed25519 / ecdsa- 开头）。")
    parts = line.split()
    if len(parts) < 2 or len(parts[1]) < 40:
        raise ValueError("公钥内容不完整。")
    return line


def downloads_dir() -> Path:
    return Path.home() / "Downloads"


def newest_file(folder: Path, pattern: str) -> Optional[Path]:
    try:
        candidates = [p for p in folder.glob(pattern) if p.is_file()]
    except Exception:
        return None
    if not candidates:
        return None
    return max(candidates, key=lambda p: p.stat().st_mtime)


def ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        answer = input(f"{prompt}{suffix}: ").strip()
    except EOFError:
        return default
    return answer or default


def ask_yes_no(prompt: str, default_yes: bool = True) -> bool:
    hint = "Y/n" if default_yes else "y/N"
    answer = ask(f"{prompt} ({hint})").lower()
    if not answer:
        return default_yes
    return answer in ("y", "yes", "是", "好")


def choose_file(kind_label: str, pattern: str, saved_path: Optional[str]) -> Path:
    """让用户确认/选择一个文件：优先已保存路径，其次 Downloads 最新文件，最后手动输入。"""
    if saved_path and Path(saved_path).is_file():
        if ask_yes_no(f"{kind_label}使用已保存的路径 {saved_path}？", True):
            return Path(saved_path)
    candidate = newest_file(downloads_dir(), pattern)
    if candidate is not None:
        mtime = datetime.fromtimestamp(candidate.stat().st_mtime, TZ_SHANGHAI)
        if ask_yes_no(
            f"{kind_label}使用 Downloads 中最新的 {candidate.name}"
            f"（{mtime:%Y-%m-%d %H:%M} 下载）？",
            True,
        ):
            return candidate
    while True:
        raw = ask(f"请输入{kind_label}的完整路径")
        path = Path(raw.strip('"')).expanduser()
        if path.is_file():
            return path
        print(f"文件不存在：{path}，请重新输入（Ctrl+C 退出）。")


# ---------------------------------------------------------------------------
# 首次设置向导
# ---------------------------------------------------------------------------
def oci_config_path() -> Path:
    return Path.home() / ".oci" / "config"


def load_retry_config() -> dict[str, Any]:
    if RETRY_CONFIG_PATH.is_file():
        try:
            return json.loads(RETRY_CONFIG_PATH.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def save_retry_config(data: dict[str, Any]) -> None:
    RETRY_CONFIG_PATH.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def setup_oci_config(force_wizard: bool = False) -> dict[str, str]:
    """确保 ~/.oci/config 可用；返回字段字典。绝不打印私钥内容。"""
    config_path = oci_config_path()
    env_fields = {
        "user": os.environ.get("OCI_USER_OCID", "").strip(),
        "tenancy": os.environ.get("OCI_TENANCY_OCID", "").strip(),
        "fingerprint": os.environ.get("OCI_FINGERPRINT", "").strip(),
        "region": REGION,
    }
    env_private_key = os.environ.get("OCI_API_KEY_PEM", "").strip()
    if any(env_fields.values()) or env_private_key:
        missing = [name for name, value in env_fields.items() if name != "region" and not value]
        if not env_private_key:
            missing.append("OCI_API_KEY_PEM")
        if missing:
            raise SystemExit("云端环境变量不完整，缺少：" + ", ".join(missing))
        problems = validate_config_fields(env_fields)
        if problems:
            raise SystemExit("云端 OCI 环境变量有问题：" + "；".join(problems))
        if "PRIVATE KEY" not in env_private_key:
            raise SystemExit("OCI_API_KEY_PEM 不是有效的 PEM 私钥内容。")
        oci_dir = Path.home() / ".oci"
        oci_dir.mkdir(parents=True, exist_ok=True)
        key_path = oci_dir / "oci_api_key.pem"
        key_path.write_text(env_private_key + "\n", encoding="utf-8")
        try:
            os.chmod(key_path, 0o600)
        except Exception:
            pass
        config_path.write_text(render_config(env_fields, key_path), encoding="utf-8")
        try:
            os.chmod(config_path, 0o600)
        except Exception:
            pass
        env_fields["key_file"] = str(key_path)
        LOG.log("已从云端 Secrets 环境变量生成临时 OCI config（不打印任何密钥内容）。")
        return env_fields
    existing = read_existing_config(config_path)
    if existing and not force_wizard:
        problems = validate_config_fields(existing)
        key_file = Path(existing.get("key_file", "")).expanduser()
        if not problems and key_file.is_file():
            if existing.get("region") != REGION:
                LOG.log(
                    f"已有 config 的 region 是 {existing.get('region')}，"
                    f"本脚本强制使用大阪 {REGION}（运行时覆盖，不改你的文件）。"
                )
            LOG.log(f"复用已有 OCI config：{config_path}（私钥路径已确认存在，内容不读取展示）")
            return existing
        LOG.log("已有 ~/.oci/config 不完整或私钥文件不存在，进入设置向导重新配置。")
        if problems:
            LOG.log("问题：" + "；".join(problems))

    print("\n=== 首次设置：OCI API key ===")
    print("请先在 Oracle 控制台创建 API key（步骤见 README.md），然后把控制台显示的")
    print("Configuration file preview 全部粘贴到下面，粘贴完按回车，再输入单独一行 END 回车。")
    print("注意：粘贴的是 config 预览（里面只有 OCID 和指纹），不要粘贴私钥内容！\n")
    lines: list[str] = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line.strip().upper() == "END":
            break
        lines.append(line)
    fields = parse_config_preview("\n".join(lines))
    problems = validate_config_fields(fields)
    if problems:
        raise SystemExit("config 预览有问题：" + "；".join(problems) + "。请重新运行并完整粘贴。")

    key_path = choose_file("API 私钥 .pem ", "*.pem", None)
    if key_path.suffix.lower() != ".pem":
        print(f"提醒：{key_path.name} 不是 .pem 后缀，请确认它确实是下载的 API 私钥文件。")
        if not ask_yes_no("继续使用这个文件？", False):
            raise SystemExit("已取消。")

    # 建议把私钥复制到 ~/.oci/ 下，避免 Downloads 清理后失效。
    oci_dir = Path.home() / ".oci"
    oci_dir.mkdir(parents=True, exist_ok=True)
    target_key = oci_dir / "oci_api_key.pem"
    final_key_path = key_path
    if key_path.resolve() != target_key.resolve():
        if ask_yes_no(f"把 API 私钥复制到 {target_key}（推荐，防止 Downloads 被清理）？", True):
            shutil.copyfile(key_path, target_key)
            try:
                os.chmod(target_key, 0o600)
            except Exception:
                pass
            final_key_path = target_key
            print("已复制（未打印私钥内容）。Downloads 里的原文件你可以自行删除。")

    if config_path.is_file():
        backup = config_path.with_name(f"config.bak-{now_shanghai():%Y%m%d%H%M%S}")
        shutil.copyfile(config_path, backup)
        print(f"旧 config 已备份为 {backup.name}")
    config_path.write_text(render_config(fields, final_key_path), encoding="utf-8")
    LOG.log(f"OCI config 已写入 {config_path}，region 强制为 {REGION}。")
    fields["region"] = REGION
    fields["key_file"] = str(final_key_path)
    return fields


def setup_ssh_pubkey(retry_cfg: dict[str, Any]) -> str:
    """确认 SSH 公钥文件，保存路径到 retry_config.json，返回公钥文本。"""
    env_pubkey = os.environ.get("SSH_PUBLIC_KEY", "").strip()
    if env_pubkey:
        pub_text = validate_pubkey_text(env_pubkey)
        LOG.log("SSH 公钥已从云端 Secrets 环境变量读取（只使用公钥）。")
        return pub_text
    saved = retry_cfg.get("ssh_public_key_path")
    pub_path = choose_file("SSH 公钥 .pub ", "*.pub", saved)
    pub_text = validate_pubkey_text(pub_path.read_text(encoding="utf-8", errors="replace"))
    retry_cfg["ssh_public_key_path"] = str(pub_path)
    save_retry_config(retry_cfg)
    LOG.log(f"SSH 公钥已确认：{pub_path.name}（只读取公钥，私钥不读取）")
    return pub_text


# ---------------------------------------------------------------------------
# OCI 客户端与资源发现
# ---------------------------------------------------------------------------
@dataclass
class Clients:
    compute: Any
    network: Any
    identity: Any
    blockstorage: Any
    tenancy_id: str
    oci: Any  # oci 模块本身（用于构造模型对象）


def make_clients(fields: dict[str, str]) -> Clients:
    try:
        import oci
    except ImportError as exc:
        raise SystemExit(
            "未安装 OCI Python SDK。请用 start.bat 运行（会自动 pip install --user oci），"
            "或手动执行：py -3 -m pip install --user oci"
        ) from exc
    config = oci.config.from_file(str(oci_config_path()), "DEFAULT")
    config["region"] = REGION  # 强制大阪，忽略 config 文件里的 region
    oci.config.validate_config(config)
    return Clients(
        compute=oci.core.ComputeClient(config, timeout=(10, 45)),
        network=oci.core.VirtualNetworkClient(config, timeout=(10, 45)),
        identity=oci.identity.IdentityClient(config, timeout=(10, 45)),
        blockstorage=oci.core.BlockstorageClient(config, timeout=(10, 45)),
        tenancy_id=fields["tenancy"],
        oci=oci,
    )


def list_all(call: Callable[..., Any], **kwargs: Any) -> list[Any]:
    """分页取全部结果；SDK 不可用时退化为单页。"""
    try:
        import oci

        return oci.pagination.list_call_get_all_results(call, **kwargs).data
    except ImportError:
        return call(**kwargs).data


def discover_availability_domain(clients: Clients) -> str:
    ads = clients.identity.list_availability_domains(
        compartment_id=clients.tenancy_id
    ).data
    if not ads:
        raise SystemExit("没有找到可用域（availability domain），请确认账号区域是大阪。")
    # 大阪只有一个可用域；多个时取第一个。
    return ads[0].name


def select_named(items: Iterable[Any], name: str) -> Optional[Any]:
    for item in items:
        if getattr(item, "display_name", None) == name:
            return item
    return None


def select_subnet(subnets: Iterable[Any]) -> Optional[Any]:
    """优先按完整名称选 public subnet；名称变化时只从可分配公网 IP 的子网中选。"""
    subnet_list = list(subnets)
    exact = select_named(subnet_list, SUBNET_NAME)
    if exact is not None and not getattr(exact, "prohibit_public_ip_on_vnic", False):
        return exact

    public_candidates = [
        subnet
        for subnet in subnet_list
        if not getattr(subnet, "prohibit_public_ip_on_vnic", False)
        and getattr(subnet, "lifecycle_state", "AVAILABLE") == "AVAILABLE"
    ]
    named_public = [
        subnet
        for subnet in public_candidates
        if str(getattr(subnet, "display_name", "")).lower().startswith("public ")
    ]
    if len(named_public) == 1:
        return named_public[0]
    if len(public_candidates) == 1:
        return public_candidates[0]
    return None


def discover_subnet(clients: Clients) -> Any:
    vcns = list_all(clients.network.list_vcns, compartment_id=clients.tenancy_id)
    vcn = select_named(vcns, VCN_NAME)
    if vcn is None:
        names = ", ".join(getattr(v, "display_name", "?") for v in vcns) or "(无)"
        raise SystemExit(
            f"大阪区域找不到 VCN「{VCN_NAME}」。现有 VCN：{names}。"
            "请确认控制台里 VCN 名称未被改动。"
        )
    subnets = list_all(
        clients.network.list_subnets,
        compartment_id=clients.tenancy_id,
        vcn_id=vcn.id,
    )
    subnet = select_subnet(subnets)
    if subnet is None:
        names = ", ".join(getattr(s, "display_name", "?") for s in subnets) or "(无)"
        raise SystemExit(
            f"VCN 里找不到可用的 public subnet「{SUBNET_NAME}」。现有子网：{names}。"
        )
    return subnet


def select_image(images: Iterable[Any]) -> Optional[Any]:
    """从镜像列表中选最新的 Canonical Ubuntu 24.04 Minimal aarch64。"""
    candidates = []
    for img in images:
        searchable = " ".join(
            str(getattr(img, field, "") or "")
            for field in ("display_name", "operating_system", "operating_system_version")
        ).lower()
        state = getattr(img, "lifecycle_state", "AVAILABLE")
        if state != "AVAILABLE":
            continue
        if (
            "ubuntu" in searchable
            and "24.04" in searchable
            and "minimal" in searchable
            and "aarch64" in searchable
        ):
            candidates.append(img)
    if not candidates:
        return None
    candidates.sort(key=lambda i: str(getattr(i, "time_created", "")), reverse=True)
    return candidates[0]


def discover_image(clients: Clients) -> Any:
    """按 Oracle 平台镜像的完整 OS version 查询，并保留宽松兜底。"""
    seen_names: list[str] = []
    for version in IMAGE_OS_VERSION_FALLBACKS:
        for use_shape in (True, False):
            kwargs: dict[str, Any] = {
                "compartment_id": clients.tenancy_id,
                "operating_system": IMAGE_OS,
                "operating_system_version": version,
                "sort_by": "TIMECREATED",
                "sort_order": "DESC",
            }
            if use_shape:
                kwargs["shape"] = SHAPE
            images = list_all(clients.compute.list_images, **kwargs)
            for img in images:
                name = str(getattr(img, "display_name", "") or "")
                if name and name not in seen_names:
                    seen_names.append(name)
            image = select_image(images)
            if image is not None:
                return image

    # 最后不带 OS version 过滤，只按名称和元数据严格筛选 ARM Minimal。
    images = list_all(
        clients.compute.list_images,
        compartment_id=clients.tenancy_id,
        operating_system=IMAGE_OS,
        shape=SHAPE,
        sort_by="TIMECREATED",
        sort_order="DESC",
    )
    for img in images:
        name = str(getattr(img, "display_name", "") or "")
        if name and name not in seen_names:
            seen_names.append(name)
    image = select_image(images)
    if image is not None:
        return image

    examples = ", ".join(seen_names[:8]) or "(API 未返回任何 Canonical Ubuntu 镜像)"
    raise SystemExit(
        "找不到 Canonical Ubuntu 24.04 Minimal aarch64 镜像，已停止（不会改用 x86 镜像）。"
        f"API 返回的镜像示例：{examples}"
    )

TERMINAL_STATES = {"TERMINATED"}


def find_blocking_instances(instances: Iterable[Any]) -> list[Any]:
    """已有非终止的 A1 实例或同名实例 => 阻止创建。"""
    blocking = []
    for inst in instances:
        state = getattr(inst, "lifecycle_state", "")
        if state in TERMINAL_STATES:
            continue
        shape = getattr(inst, "shape", "")
        name = getattr(inst, "display_name", "")
        if shape == SHAPE or name == INSTANCE_NAME:
            blocking.append(inst)
    return blocking


def check_existing_instances(clients: Clients) -> list[Any]:
    instances = list_all(
        clients.compute.list_instances, compartment_id=clients.tenancy_id
    )
    return find_blocking_instances(instances)


def check_boot_volume_budget(clients: Clients, ad_name: str) -> None:
    """启动卷总量检查：已有非终止启动卷 + 100GB 不得超过 200GB 免费总额。"""
    try:
        volumes = list_all(
            clients.blockstorage.list_boot_volumes,
            availability_domain=ad_name,
            compartment_id=clients.tenancy_id,
        )
    except Exception as exc:  # 查不到时只警告，不误杀
        LOG.log(f"提醒：启动卷用量查询失败（{type(exc).__name__}），继续但请自行确认未超 200GB。")
        return
    used = sum(
        int(getattr(v, "size_in_gbs", 0) or 0)
        for v in volumes
        if getattr(v, "lifecycle_state", "") not in TERMINAL_STATES
    )
    LOG.log(f"已有启动卷共 {used} GB，本次新建 {BOOT_VOLUME_GB} GB，免费总额上限 200 GB。")
    if used + BOOT_VOLUME_GB > 200:
        raise SystemExit(
            f"启动卷将超免费总额（已有 {used} GB + 新建 {BOOT_VOLUME_GB} GB > 200 GB），已停止。"
            "请先删除不用的启动卷。"
        )


def build_launch_kwargs(
    ad_name: str, tenancy_id: str, subnet_id: str, image_id: str, ssh_pubkey: str
) -> dict[str, Any]:
    """构造创建参数（纯 dict，便于离线测试规格被锁死）。"""
    return {
        "availability_domain": ad_name,
        "compartment_id": tenancy_id,
        "display_name": INSTANCE_NAME,
        "shape": SHAPE,
        "ocpus": OCPUS,
        "memory_in_gbs": MEMORY_GB,
        "image_id": image_id,
        "boot_volume_size_in_gbs": BOOT_VOLUME_GB,
        "subnet_id": subnet_id,
        "assign_public_ip": True,
        "ssh_authorized_keys": ssh_pubkey,
    }


def launch_instance(clients: Clients, kwargs: dict[str, Any]) -> Any:
    oci = clients.oci
    models = oci.core.models
    details = models.LaunchInstanceDetails(
        availability_domain=kwargs["availability_domain"],
        compartment_id=kwargs["compartment_id"],
        display_name=kwargs["display_name"],
        shape=kwargs["shape"],
        shape_config=models.LaunchInstanceShapeConfigDetails(
            ocpus=kwargs["ocpus"], memory_in_gbs=kwargs["memory_in_gbs"]
        ),
        source_details=models.InstanceSourceViaImageDetails(
            image_id=kwargs["image_id"],
            boot_volume_size_in_gbs=kwargs["boot_volume_size_in_gbs"],
        ),
        create_vnic_details=models.CreateVnicDetails(
            subnet_id=kwargs["subnet_id"],
            assign_public_ip=kwargs["assign_public_ip"],
        ),
        metadata={"ssh_authorized_keys": kwargs["ssh_authorized_keys"]},
        is_pv_encryption_in_transit_enabled=True,
    )
    # 显式关闭 SDK 内部重试：无容量是 500，内部退避只会拖长单次尝试，
    # 超时后还可能重复提交；重试节奏由外层调度统一控制。
    return clients.compute.launch_instance(
        details, retry_strategy=oci.retry.NoneRetryStrategy()
    ).data


# ---------------------------------------------------------------------------
# 成功后：轮询状态 / 公网 IP / 通知
# ---------------------------------------------------------------------------
def poll_instance(clients: Clients, instance_id: str, timeout_s: int = 900) -> Any:
    deadline = time.time() + timeout_s
    last_state = ""
    while time.time() < deadline:
        inst = clients.compute.get_instance(instance_id).data
        state = getattr(inst, "lifecycle_state", "")
        if state != last_state:
            LOG.log(f"实例状态：{state}")
            last_state = state
        if state == "RUNNING":
            return inst
        if state in ("TERMINATED", "TERMINATING"):
            raise SystemExit(f"实例进入 {state} 状态，创建未成功，请到控制台查看原因。")
        time.sleep(20)
    LOG.log("等待 RUNNING 超时，实例可能仍在启动，请到控制台确认。")
    return clients.compute.get_instance(instance_id).data


def fetch_public_ip(clients: Clients, instance_id: str) -> Optional[str]:
    attachments = list_all(
        clients.compute.list_vnic_attachments,
        compartment_id=clients.tenancy_id,
        instance_id=instance_id,
    )
    for att in attachments:
        vnic_id = getattr(att, "vnic_id", None)
        if not vnic_id:
            continue
        vnic = clients.network.get_vnic(vnic_id).data
        public_ip = getattr(vnic, "public_ip", None)
        if public_ip:
            return public_ip
    return None


def ring_bell() -> None:
    try:
        import winsound

        for freq in (880, 1174, 1568):
            winsound.Beep(freq, 250)
    except Exception:
        print("\a\a\a", flush=True)


def handle_success(clients: Clients, instance: Any, open_console: bool = True) -> dict[str, Any]:
    LOG.log(f"创建请求已接受，实例 {INSTANCE_NAME}（{mask_ocid(instance.id)}），等待启动...")
    inst = poll_instance(clients, instance.id)
    public_ip = None
    for _ in range(15):  # 公网 IP 可能稍晚出现
        public_ip = fetch_public_ip(clients, instance.id)
        if public_ip:
            break
        time.sleep(10)
    result = {
        "instance_name": INSTANCE_NAME,
        "instance_id": instance.id,
        "state": getattr(inst, "lifecycle_state", ""),
        "region": REGION,
        "shape": SHAPE,
        "ocpus": OCPUS,
        "memory_gb": MEMORY_GB,
        "boot_volume_gb": BOOT_VOLUME_GB,
        "public_ip": public_ip,
        "ssh_username": SSH_USERNAME,
        "ssh_command": f"ssh {SSH_USERNAME}@{public_ip}" if public_ip else None,
        "created_at_shanghai": ts(),
    }
    redact_success = (
        os.environ.get("GITHUB_ACTIONS", "").lower() == "true"
        or os.environ.get("ORACLE_RETRY_REDACT_SUCCESS", "") == "1"
    )
    LOG.log("🎉 抢到了！实例已创建。")
    if redact_success:
        LOG.log(f"状态：{result['state']}。公网 IP 已隐藏，请到 Oracle 控制台查看。")
    else:
        SUCCESS_PATH.write_text(
            json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        LOG.log(f"状态：{result['state']}，公网 IP：{public_ip or '尚未分配，请到控制台查看'}")
        if public_ip:
            LOG.log(f"SSH 登录：ssh -i <你的SSH私钥路径> {SSH_USERNAME}@{public_ip}")
        LOG.log(f"详情已写入 {SUCCESS_PATH.name}（含实例 ID，请勿外发）。")
    ring_bell()
    if open_console:
        try:
            webbrowser.open(CONSOLE_URL)
        except Exception:
            pass
    return result


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
@dataclass
class Prepared:
    clients: Clients
    ad_name: str
    subnet: Any
    image: Any
    ssh_pubkey: str


def prepare(force_wizard: bool) -> Prepared:
    fields = setup_oci_config(force_wizard=force_wizard)
    retry_cfg = load_retry_config()
    ssh_pubkey = setup_ssh_pubkey(retry_cfg)
    clients = make_clients(fields)
    LOG.log(f"正在发现大阪资源（区域强制 {REGION}，租户 {mask_ocid(clients.tenancy_id)}）...")
    ad_name = discover_availability_domain(clients)
    subnet = discover_subnet(clients)
    image = discover_image(clients)
    LOG.log(f"可用域：{ad_name}")
    LOG.log(f"子网：{subnet.display_name}（{mask_ocid(subnet.id)}，public）")
    LOG.log(f"镜像：{image.display_name}（{mask_ocid(image.id)}）")
    return Prepared(clients, ad_name, subnet, image, ssh_pubkey)


def report_blocking(blocking: list[Any]) -> None:
    for inst in blocking:
        LOG.log(
            f"发现已有实例：{getattr(inst, 'display_name', '?')} / "
            f"{getattr(inst, 'shape', '?')} / {getattr(inst, 'lifecycle_state', '?')} / "
            f"{mask_ocid(getattr(inst, 'id', ''))}"
        )
    LOG.log(
        "为避免重复创建和超出免费额度，脚本已停止。"
        "如果这台就是你要的服务器，不用再抢；如果它正在终止，等它完全 TERMINATED 后再运行。"
    )


def attempt_once(prep: Prepared) -> Any:
    """尝试创建一次。成功返回实例；失败抛异常由上层分类。"""
    blocking = check_existing_instances(prep.clients)
    if blocking:
        report_blocking(blocking)
        raise SystemExit(2)
    kwargs = build_launch_kwargs(
        prep.ad_name,
        prep.clients.tenancy_id,
        prep.subnet.id,
        prep.image.id,
        prep.ssh_pubkey,
    )
    LOG.log(
        f"提交创建：{INSTANCE_NAME} / {SHAPE} / {OCPUS} OCPU / {MEMORY_GB} GB / "
        f"启动卷 {BOOT_VOLUME_GB} GB / 公网 IPv4"
    )
    return launch_instance(prep.clients, kwargs)


def acquire_lock() -> None:
    if LOCK_PATH.is_file():
        raise SystemExit(
            f"检测到锁文件 {LOCK_PATH.name}，可能已有另一个重试脚本在运行。"
            "请确认没有其他窗口在跑之后，删除该文件再重试。"
        )
    LOCK_PATH.write_text(f"pid={os.getpid()} started={ts()}\n", encoding="utf-8")


def release_lock() -> None:
    try:
        LOCK_PATH.unlink()
    except Exception:
        pass


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Oracle 大阪 Always Free ARM（2核12GB）安全自动重试"
    )
    parser.add_argument("--dry-run", action="store_true",
                        help="只验证 config、发现资源、检查已有实例，不创建")
    parser.add_argument("--once", action="store_true", help="只尝试创建一次")
    parser.add_argument("--setup", action="store_true", help="强制重新运行设置向导")
    parser.add_argument("--no-open", action="store_true", help="成功后不自动打开控制台")
    parser.add_argument("--wait-scale", type=float, default=1.0,
                        help=argparse.SUPPRESS)  # 测试用：缩放等待时间
    args = parser.parse_args(argv)

    print("=" * 64)
    print(" Oracle 大阪免费 ARM 重试脚本（固定 2 OCPU / 12 GB / 100 GB）")
    print(" 只在本机运行；关机/休眠会暂停；Ctrl+C 可随时停止。")
    print("=" * 64)

    prep = prepare(force_wizard=args.setup)

    if args.dry_run:
        blocking = check_existing_instances(prep.clients)
        if blocking:
            report_blocking(blocking)
            return 2
        check_boot_volume_budget(prep.clients, prep.ad_name)
        LOG.log("dry-run 通过：config、可用域、子网、镜像均正常，且没有已有 A1/同名实例。")
        LOG.log("正式抢机请运行 start.bat（不带参数）或 start.bat --once 先试一次。")
        return 0

    acquire_lock()
    try:
        check_boot_volume_budget(prep.clients, prep.ad_name)
        attempt = 0
        while True:
            attempt += 1
            LOG.attempt = attempt
            try:
                instance = attempt_once(prep)
            except SystemExit:
                raise
            except BaseException as exc:  # noqa: BLE001 - 需要统一分类
                if isinstance(exc, KeyboardInterrupt):
                    raise
                status, code, message = extract_error_info(exc)
                kind, explanation = classify_error(status, code, message)
                LOG.log(f"失败：status={status} code={code} message={message[:300]}")
                LOG.log(explanation)
                if kind == "fatal":
                    return 3
                if args.once:
                    LOG.log("--once 模式：只尝试一次，已结束。")
                    # 5 专用于 429，让 GitHub Actions 当轮额外退避后再结束。
                    return 5 if kind == "rate_limit" else 4
                wait = int(wait_seconds(kind) * args.wait_scale)
                next_time = now_shanghai() + timedelta(seconds=wait)
                LOG.log(f"等待 {wait} 秒后重试（约 {next_time:%H:%M:%S}）。Ctrl+C 可停止。")
                time.sleep(wait)
                continue
            handle_success(prep.clients, instance, open_console=not args.no_open)
            return 0
    except KeyboardInterrupt:
        LOG.log("已手动停止（Ctrl+C）。已创建的资源不会被删除；下次运行会先检查已有实例。")
        return 130
    finally:
        release_lock()


if __name__ == "__main__":
    sys.exit(main())
