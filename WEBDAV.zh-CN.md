# CloudRedirect WebDAV 测试版（Linux x86-64）

基于 The-J-01 `v2.6.6-linux64.11`（`27da01d`），参考 Vigno04 `v4.2.1` 的 WebDAV 目录遍历方式，按 The-J-01 的 `ICloudProvider` 接口实现。保留原有存档布局，不迁移到 Cloud V4。此版本的 WebDAV 表单和连接提示为简体中文，其他页面沿用原界面。

## 使用

1. 先备份本地存档。首次验证请使用独立的 WebDAV 子目录，避免与另一台设备或 Cloud V4 共用。不要把普通游戏文件夹直接当作 CloudRedirect 远端目录。
2. 保持 `cloud-redirect-ui`、`cloud_redirect_cli`、`cloud_redirect.so` 在同一目录，运行 `./cloud-redirect-ui`。如果已经部署过旧版，需通过 Setup 将本版核心和 CLI 一起更新。界面会优先使用已部署的 CLI；旧 CLI 不认识 WebDAV 命令。此包使用本机 Qt 6 桌面运行库，未打包成 Flatpak。
3. 在 **Cloud Provider → WebDAV** 输入服务器的 WebDAV 端点，例如 `https://dav.example.com/dav/`。用户名与应用专用密码单独填写。远程子目录默认 `CloudRedirect/`，支持中文和多级目录；子目录按原始文件名填写，无需转义。只有公开的读写服务才勾选匿名访问。
4. **测试连接**会按需创建子目录，在其中上传随机命名的 `cr-check-*.tmp` 测试文件，读回校验并删除。只测试不会启用新服务或保存密码。测试期间断线或服务拒绝删除时，远端可能留下测试文件。
5. **保存并启用**会再次验证读写，成功后切换配置。重启 Steam 后生效。切换服务商不会自动搬运已有云端存档。先用一个可丢弃的测试存档核对上传、退出和重新下载，再用于正式存档。

## 要求与排错

- 推荐 HTTPS，始终校验服务器证书。回环地址可直接使用 HTTP。局域网 NAS 等非回环地址输入 `http://` 后，须勾选 **允许非回环 HTTP（仅限可信网络）**。保存后此选项随当前配置保留，修改服务器地址后需要重新确认。CLI 的对应布尔字段是 `allow_insecure_http`，默认关闭。
- **HTTP 以明文传输存档和认证信息。** 同一路径上的第三方可能获取凭据或篡改存档。请提供可直接访问的 DAV 端点，避免网页登录地址、重定向入口和含凭据或查询参数的链接。支持匿名或 HTTP Basic，建议使用限定存档目录权限的应用专用账户。
- 服务需支持 `PROPFIND`（Depth 0/1）、`MKCOL`、`PUT`、`GET`、`DELETE`、`HEAD`，并正确返回 DAV 多状态 XML。需要 Expat（`libexpat.so.1`）解析响应。遇到部分目录失败、异常响应或根目录不可用时，同步应停止并保留本地数据。
- 密码通过标准输入交给本机 CLI，并用 `libsecret-1.so.0` 存入桌面 Secret Service。使用 KDE 时需启用兼容的 Secret Service，或使用 GNOME Keyring。服务不可用时不回退到明文文件。服务器、目录或用户名变化后需重新输入密码。相同配置可留空沿用已保存条目。
- `$XDG_CONFIG_HOME/CloudRedirect/webdav.json`（默认 `~/.config/CloudRedirect/webdav.json`）只保存服务器、目录、用户名、匿名标记和 HTTP 许可选项。切换提供商会保留该配置；如需彻底移除授权，请同时在系统密钥环中删除对应的 `CloudRedirect WebDAV` 条目。
- 401 表示登录失败，403 通常表示路径或权限有问题。检查是否能列目录、新建目录、上传、下载和删除文件。没有测试真实账号、特定网盘服务或真实游戏的端到端同步。

## 从源码复测

在项目根目录运行以下命令。测试使用隔离的 HOME 和临时回环服务，不需要真实账号。

```sh
cmake -S . -B build-webdav -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-webdav -j 6
ctest --test-dir build-webdav --output-on-failure
cmake -S ui-linux -B build-webdav-ui -G Ninja -DCMAKE_BUILD_TYPE=Release -DCR_BUILD_WEBDAV_UI_TEST=ON
cmake --build build-webdav-ui -j 4
python3 tests/webdav_integration.py build-webdav/cloud_redirect_cli build-webdav/webdav_roundtrip --ui build-webdav-ui/webdav_ui_test
```

Steam Runtime 兼容构建使用 `bash scripts/build-linux64.sh`。同时运行两个构建目录的测试时，请分别设置独立的 `TMPDIR`，部分上游测试使用固定临时文件名。`tests/webdav_integration.py` 支持以下附加参数：

- `--real`：使用本地 WsgiDAV + Cheroot 服务，需在测试虚拟环境中安装 `wsgidav` 和 `cheroot`。
- `--keyring /path/to/gnome-keyring-daemon`：在新建的 D-Bus 会话和临时用户目录验证测试凭据的存储和读取。需要 `dbus-run-session`、`gdbus`、`libsecret` 和该守护程序。
- `--ui /path/to/webdav_ui_test`：在 Qt 离屏模式下测试表单、连接失败、测试不启用、保存、重新加载及切换。
