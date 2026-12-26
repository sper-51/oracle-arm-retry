# Oracle 大阪 ARM 云端重试（GitHub Actions）

这个版本把脚本放到 GitHub Actions 云端运行，电脑可以关机。目标固定为大阪 `ap-osaka-1` 一台 `VM.Standard.A1.Flex`、2 OCPU / 12GB / 100GB 启动卷 / Ubuntu 24.04 Minimal aarch64 / 公网 IPv4。

## 仓库类型

- 推荐新建一个**公开仓库**只放本包代码。公开仓库的标准 GitHub Actions runner 免费；Secrets 不会公开，成功日志也不会打印公网 IP。
- 私有仓库也能跑，但每小时启动一个长循环 job，循环内部约每 5 分钟尝试一次会很快消耗免费 Actions 分钟数。
- 不要把任何密钥、config、success.json 提交到仓库。只把密钥填进 GitHub Secrets。
- 不要给 workflow 增加 pull_request 触发器。

## 需要添加的 Secrets

在仓库 `Settings -> Secrets and variables -> Actions -> New repository secret` 依次添加：

1. `OCI_USER_OCID`：本地 `~/.oci/config` 里的 `user=` 值。
2. `OCI_TENANCY_OCID`：本地 config 里的 `tenancy=` 值。
3. `OCI_FINGERPRINT`：本地 config 里的 `fingerprint=` 值。
4. `OCI_API_KEY_PEM`：API 私钥 `.pem` 文件的全部内容，包括 BEGIN/END 行。
5. `SSH_PUBLIC_KEY`：SSH 公钥 `.pub` 文件的一整行内容。

不要把这些值发到聊天、Issue、README 或代码里。

## 启用步骤

1. 把本包全部文件上传到仓库默认分支根目录，保持 `.github/workflows/oracle-arm.yml` 路径不变。
2. 添加上面 5 个 Secrets。
3. 打开仓库 `Actions`，选择 `Oracle Osaka ARM Retry`，点 `Run workflow`，先用 `dry-run` 手动运行一次。
4. dry-run 通过后，定时任务每小时启动/续上一个长循环 job，循环内部约每 5 分钟自动尝试一次。GitHub 定时任务可能延迟，偶尔也会跳过。
5. 本地脚本和云端 workflow 不要同时长期运行；确认云端 dry-run 通过后，停掉本地脚本。

## 成功后

- 脚本发现实例已创建或已有 A1/同名实例时，会自动禁用 workflow，避免重复创建。
- 公网 IP 不写进公开日志，请到 Oracle 控制台查看。
- 成功后删除 GitHub 里的 5 个 Secrets，并在 Oracle `My profile -> Tokens and keys` 删除这次抢机专用 API key。删除 API key 不影响实例和 SSH 登录。
- SSH 私钥仍只在你的电脑上，用它登录 `ubuntu@<公网IP>`。

## 退出码

- `0`：创建成功，或 dry-run 通过。
- `2`：已有 A1/同名实例，停止并禁用 workflow。
- `4`：无容量，本次正常结束，等待下一次定时任务。
- `5`：被限流（429），workflow 当轮额外等待 5 分钟后正常结束。
- 其他：配置或权限错误，workflow 显示失败，需要看日志处理。
