# VaultHome

使用 Rust 构建的本地账户信息管理器。黑色与深灰色三栏桌面界面按照提供的草图布局：**平台 → 账户 → 账户详情**。

## 启动

Windows 上安装 Rust stable 和 Visual Studio C++ Build Tools 后，在项目目录执行：

```powershell
cargo run --release
```

生成的独立程序：`target\release\VaultHome.exe`。无需安装浏览器运行时或数据库服务。

```powershell
# 指定数据目录（也可用于恢复备份）
cargo run --release -- --data-dir "D:\MyVault"

# 独立临时档案，展示三栏布局；关闭后自动删除演示数据
cargo run --release -- --demo
```

## 平台配置

程序读取 **exe 所在目录**下的 `Platforms/Platforms.toml`，与工作目录及 `--data-dir` 无关。将项目中的 `Platforms` 文件夹复制到 exe 旁边（开发运行时放到 `target/debug` 或 `target/release`）。配置示例：

```toml
Microsoft = "Icons/Microsoft.png"
Apple = "Icons/Apple.png"
"自定义平台" = "Icons/Custom.png"
"Interactive Brokers" = "Icons/Interactive Brokers.png"
```

图标路径相对于 `Platforms` 目录，PNG 图标在运行时加载；空路径、缺失或损坏的图标使用平台名称首字代替。平台按配置顺序显示，名称不能为空且最多 150 个 UTF-8 字节；含空格、中文或点号的名称请加引号。

保存配置后约一秒内更新平台列表和图标。空配置有效，此时不能新建账户。配置缺失或无效时显示错误；运行中暂时保留上次有效配置，修复后自动恢复。删除平台配置不会删除账户：含已有账户的平台仍显示，可查看、编辑和删除已有账户，但不能再新建；重新加入同名配置即可恢复。重命名平台等同于删除旧平台并新增平台，不会迁移账户。

## 使用

1. 创建档案，填写档案名称，设置 1–8 个密码。每个密码可自定义别名，需要二次确认，至少 8 个字符。
2. **每次解锁必须填写全部密码**。每个输入框对应原来的别名，顺序由档案固定。
3. 从 `Platforms/Platforms.toml` 配置的平台中选择一个后添加账户，填写名称、用户名、邮箱、密码、网站、2FA 密钥或恢复码、备注。账户平台随当前选择固定，新建和编辑时均不可修改。
4. 从平台列表筛选账户，使用搜索。详情中的所有已填写条目直接显示明文，支持复制。
5. 删除账户为永久删除，无法恢复。
6. “密码组合”先验证完整原组合，再设置完整新组合，可添加或减少密码数量。

`Ctrl+N` 新建账户；`Ctrl+L` 锁定。闲置五分钟自动锁定，未保存的编辑随锁定清除。复制内容在锁定或退出程序时清除，只有剪贴板仍为本次复制的内容时才清除，避免覆盖其他程序新复制的内容。未保存的账户编辑在关闭程序前会提示。

2FA 字段用于保管 TOTP 密钥或恢复码，当前不生成动态验证码。

## 密码组合和加密格式

这里的多密码是 **AND 组合**，没有任意一个密码可以独立解锁的入口。

先构建一份确定性的二进制编码，然后仅调用一次 Argon2id：

```text
encoded = domain || LP(profile_id) || LE32(password_count)
          || LP(slot_1_id) || LP(alias_1) || LP(password_1)
          || LP(slot_2_id) || LP(alias_2) || LP(password_2)
          || ...

LP(x) = LE32(UTF8(x).byte_length) || UTF8(x)
domain = UTF8("VaultHome/v1/all-passwords-required\0")

unlock_key = Argon2id(encoded, random_profile_salt,
                     memory=2097152 KiB, iterations=8, parallelism=1, output=32 bytes)
```

Argon2id 固定使用 2048 MiB 内存和 8 轮迭代。单次派生需要约 2 GiB 内存；新建、解锁及重设密码组合会明显耗时。不提供旧参数兼容逻辑，使用旧参数创建的档案及备份无法由此版本解锁。

所有密码共同编码后才进入 Argon2id，**不分别哈希密码，也不对独立派生密钥进行组合**。长度前缀区分 `ab + c` 与 `a + bc`。密码保留精确 UTF-8 字节，包括空格，不做 trim 或 Unicode 规范化。

解锁密钥以 XChaCha20-Poly1305 包装随机 256 位数据密钥。数据密钥加密整个账户集合的 JSON，自定义 DAT 文件只保存加密后的账户内容。每次加密使用新的随机 192 位 nonce，并以版本、用途和档案 ID 绑定关联数据。密码组合重设会更换随机盐和数据密钥，并通过原子替换一次性提交。会话使用 revision 检查，避免覆盖另一个进程已保存的数据。

### 自定义 DAT 容器

文件使用自定义二进制结构：16 字节 `VAULTHOME\0DAT\0\0\0` 文件标识、32 位格式号、32 位档案数量，随后依次记录每个档案的元数据、64 位修订号、加密数据密钥及账户密文。所有整数采用小端序，变长字段带有 32 位字节长度。元数据使用 UTF-8 JSON 编码；账户内容始终加密。

读入时校验文件标识、长度、数量及字段上限，拒绝截断数据、额外尾随数据和重复档案。单个档案的账户内容最多 16 MiB，整个文件最多 256 MiB，最多 1024 个档案。

写入先在同目录创建临时文件并刷盘，再原子替换正式 `.dat` 文件。旁边的 `.dat.lock` 是跨进程读写锁，不保存账户内容；请勿在程序运行时删除它。备份同样使用 `.dat` 容器，且禁止覆盖已有文件。

实现使用 [RustCrypto Argon2](https://docs.rs/argon2/0.5.3/argon2/) 的原始密钥派生接口和 [XChaCha20-Poly1305](https://docs.rs/chacha20poly1305/0.10.1/chacha20poly1305/)。界面使用 [Slint 1.18.1](https://docs.rs/slint/1.18.1/slint/)，采用 winit 窗口后端和软件渲染器。

## 数据和恢复

默认 Windows 数据路径：

```text
%LOCALAPPDATA%\RoeyQian\VaultHome\data\VaultHome.dat
```

程序首页也显示实际路径。档案名称、创建时间、密码数量、密码别名、随机盐及格式版本是可见元数据；平台名称、账户名称、账户字段均在密文内。请不要把秘密写进档案名称或密码别名。

恢复备份：关闭程序，把备份复制到一个**新的空目录**并命名为 `VaultHome.dat`，再用 `--data-dir` 指向该目录打开。原目录可保留，便于恢复。

遗失任意一个所需密码即无法恢复，没有后门或找回功能。旧备份仍使用生成备份时的原密码组合。程序没有云同步、遥测或联网业务功能。

敏感模型、密码输入和原始序列化缓冲区使用 `zeroize` 清理；操作系统剪贴板历史、内存交换、崩溃转储和 GUI/系统内部的临时副本不在这一保证范围内。当前是尚未经过独立安全审计的首个实现。

界面采用黑色与深灰色配色、360 / 290 像素侧栏、圆角卡片及三栏结构。界面默认使用 Noto Serif SC Bold，字体文件 `crates/core/assets/fonts/notoserif-sc-bold.otf` 随程序嵌入；未覆盖的字符使用系统字体回退。

## 界面与语言

右上角可即时切换 **中文 / EN / 日本語**。切换保留当前输入内容，档案名称、密码别名和账户数据保持原文。普通运行将语言偏好原子保存到数据目录下的 `preferences.json`；演示模式不写入正式偏好设置。

普通运行也会记住窗口位置、尺寸、最大化及全屏状态，下次启动自动恢复。移动或调整窗口停止约一秒后保存，退出时再次保存；最小化不覆盖普通窗口尺寸。若原显示器已断开且窗口标题栏不可见，使用系统默认位置。

也可在启动时指定语言（优先于已保存的偏好）：

```powershell
cargo run --release -- --lang en
cargo run --release -- --lang ja
cargo run --release -- --lang zh-CN
```

- `crates/app/src/main.rs`、`crates/app/build.rs`：桌面可执行入口与 Windows 图标资源编译。
- `crates/core/gui/app.slint`：声明式布局、复用控件、键盘与交互绑定。
- `crates/core/src/app.rs`：UI 状态、业务操作、后台任务及敏感界面数据清理。
- `crates/core/src/i18n.rs`：翻译键查询、命名参数替换、存储错误的翻译适配。
- `crates/core/assets/lang/zh-CN.json`、`crates/core/assets/lang/en.json`、`crates/core/assets/lang/ja.json`：随程序编译的三语翻译表。
- `crates/core/build.rs`：通过 slint-build 编译界面。

文案使用稳定的语义键，例如 `common.save`、`auth.unlock_submit`、`error.authentication`；带参数文案使用 `{count}`、`{path}` 等命名占位符。新增文案时同步更新三份 JSON；测试会检查键和占位符一致性。系统文件错误的详细原因由操作系统提供，其语言取决于系统设置。

## 验证

```powershell
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

集成测试涵盖完整组合验证、错误或缺失密码、编码边界、精确 UTF-8、密文持久化、增改及删除、密码组合重设、并发写入冲突、篡改检测、档案隔离、备份恢复和输入校验。

开发时可将指定画面渲染为 PNG（仅保存到不存在的文件，完成后退出）：

```powershell
cargo run -- --demo --capture artifacts\vault.png
cargo run -- --demo --lang en --demo-view editor --capture artifacts\editor-en.png
cargo run -- --demo --lang ja --demo-view security --capture artifacts\security-ja.png
```

截图仅允许与 `--demo` 一起使用，避免捕获正式档案内容。`--demo-view` 支持 `home`、`create`、`unlock`、`editor` 和 `security`，省略时显示三栏账户页面。

迁移回归检查使用 Slint 无窗口测试后端，覆盖切换语言保留输入、建档与解锁、账户校验及保存、搜索、删除、密码组合重设、关闭确认和自动锁定后的敏感属性清空。

