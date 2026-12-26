# 三目标（Claude / Duet / ChatGPT）采集项与 ClaudeWilson 处置动作长期对账表

> **自动生成与长期维护**：由 `tools/target_watch/watch.py` 根据 `baselines/*/history/*.json`、`hook_coverage_registry.json`、`signal_glossary.json` 与 `backlog.json` 自动生成，最后更新：**2026-12-26T16:58:12+09:00**。  
> **版本增量图例**：`🆕 vX.Y.Z` = **最新一版相对上一基线新增字段**；`🆕 vX.Y.Z (split首次)` = 因首次纳入 split APK（如 `arm64_v8a`）而补全的原生信号；`✓ vA.B.C` = 自 `vA.B.C` 基线起已存在；`—` = 当前最新版未检出。

## 0. 当前基线与版本演进总览

| 目标 | 包名 | 上一基线 | 当前最新版 | 总信号数 | 本版新增 (`🆕`) | 本版移除 (`➖`) |
|---|---|---|---|---|---|---|
| `claude` | `com.anthropic.claude` | `v1.261218.19` (26121819) | `v1.261224.19` (26122419) | 265 | **2** | 2 |
| `duet` | `com.anthropic.aibo` | `v1.261218.17` (26121817) | `v1.261223.17` (26122317) | 180 | **7** | 2 |
| `chatgpt` | `com.openai.chatgpt` | `v1.2026.300` (2630015) | `v1.2026.349` (2634921) | 323 | **41** | 2 |

## 1. 新版本新增字段速览（`🆕 New in Latest`）

### `claude`：`v1.261218.19 (26121819)` → `v1.261224.19 (26122419)`

| 新增字段 / 信号 | 采集源（静/动） | 使用场景 / 备注 | 来源标注 | ClaudeWilson 动作 |
|---|---|---|---|---|
| `TelephonyManager.getDataNetworkType` | `静态 · DEX` | 读取当前数据网络制式（5G NR / LTE 等），用于网络质量遥测 | 🆕 **`v1.261224.19`** | ⚪ `[已归档噪音]` |
| `Store: shared_prefs/debug_secret_prefs_enc.xml` | `静态 · Store/SDK` | Claude / Duet 内部研发调试加密偏好文件（EncryptedSharedPreferences b91.c，正式版无身份写入，且数据清理已全量清除 shared_prefs） | 🆕 **`v1.261224.19`** | ⚪ `[已归档噪音]` · `DataClean.java` |

### `duet`：`v1.261218.17 (26121817)` → `v1.261223.17 (26122317)`

| 新增字段 / 信号 | 采集源（静/动） | 使用场景 / 备注 | 来源标注 | ClaudeWilson 动作 |
|---|---|---|---|---|
| `SensorManager.getAngleChange` | `静态 · DEX` | Compose UI 倾斜/视差动画（e99.bc_），非风控身份信号 | 🆕 **`v1.261223.17`** | ⚪ `[已归档噪音]` |
| `SensorManager.getRotationMatrixFromVector` | `静态 · DEX` | Compose UI 旋转向量矩阵计算（e99.bc_），非风控身份信号 | 🆕 **`v1.261223.17`** | ⚪ `[已归档噪音]` |
| `Debug.isDebuggerConnected` | `静态 · DEX` | 反调试检查：判断当前进程是否附加了 Java 调试器 | 🆕 **`v1.261223.17`** | 🟢 `[Hook-Java]` · `RootArtifactHooks.java` |
| `Debug.waitingForDebugger` | `静态 · DEX` | 反调试检查：判断进程是否在等待调试器连接 | 🆕 **`v1.261223.17`** | 🟢 `[Hook-Java]` · `RootArtifactHooks.java` |
| `RUN_USER_INITIATED_JOBS` | `静态 · Manifest` | Android 14+ 用户主动发起长时后台传输任务权限（如 PDF/附件下载，非风控指纹） | 🆕 **`v1.261223.17`** | ⚪ `[已归档噪音]` |
| `query: com.android.providers.downloads` | `静态 · Manifest` | Android 系统下载文档提供器（SAF 文件/PDF 附件选择器读取，非设备指纹或风控采集） | 🆕 **`v1.261223.17`** | ⚪ `[已归档噪音]` |
| `Store: shared_prefs/debug_secret_prefs_enc.xml` | `静态 · Store/SDK` | Claude / Duet 内部研发调试加密偏好文件（EncryptedSharedPreferences b91.c，正式版无身份写入，且数据清理已全量清除 shared_prefs） | 🆕 **`v1.261223.17`** | ⚪ `[已归档噪音]` · `DataClean.java` |

### `chatgpt`：`v1.2026.300 (2630015)` → `v1.2026.349 (2634921)`

| 新增字段 / 信号 | 采集源（静/动） | 使用场景 / 备注 | 来源标注 | ClaudeWilson 动作 |
|---|---|---|---|---|
| `SensorManager.getSensorList` | `静态 · DEX` | 枚举设备硬件传感器列表（改机型时 SensorHooks 按目标旗舰 SoC 对齐 mName/mVendor） | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java]` · `SensorHooks.java`, `PersonaSynth.java` |
| `LinkProperties.getDomains` | `静态 · DEX` | 读取当前网络链路 DNS 搜索域（ChatGPT v1.2026.349 新增，NetworkHooks 在隧道接口强制返 null 防 VPN 域名泄漏） | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `Network.bindSocket` | `静态 · DEX` | 将原始 Socket 绑定至指定底层 Network 句柄（绕过默认路由/VPN 路由校验） | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `Network.openConnection` | `静态 · DEX` | 绑定指定底层 android.net.Network 请求 /cdn-cgi/trace（Proxy.NO_PROXY，h47/cg 绕过 VPN 探测真实物理出口 IP） | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `ParcelFileDescriptor.getFd` | `静态 · DEX` | h37/d0 case 18 提取原生 fd 供 RustSystem.socket(TCP_INFO) 探测【随 T1 getsockopt 一并攻克】 | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Native]` · `cwpersona.c` |
| `SystemProperties.get` | `静态 · DEX` | 读取底层 Android 系统属性（ro.*/gsm.* 等），绕过 Build 静态字段时常用 | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java+Native]` · `SystemPropertiesHooks.java`, `cwpersona.c` |
| `KeyGenParameterSpec.Builder.setAttestationChallenge` | `静态 · DEX` | 发起硬件 TEE KeyStore 证书链证明（验证 BL 锁与系统完整性） | 🆕 **`v1.2026.349`** | 🟣 `[T2系统联动]` · `TrickyStoreSync.java`, `ClaudeRiskCollector.java`, `Attest.java` |
| `KeyGenParameterSpec.Builder.setIsStrongBoxBacked` | `静态 · DEX` | 请求独立安全芯片（StrongBox）签发密钥证明 | 🆕 **`v1.2026.349`** | 🟣 `[T2系统联动]` · `TrickyStoreSync.java`, `Attest.java` |
| `KeyInfo.getSecurityLevel` | `静态 · DEX` | 查询密钥所在安全级别（Software / TEE / StrongBox） | 🆕 **`v1.2026.349`** | 🟣 `[T2系统联动]` · `TrickyStoreSync.java`, `ClaudeRiskCollector.java` |
| `KeyInfo.isInsideSecureHardware` | `静态 · DEX` | 检查密钥是否存于 TEE/StrongBox 安全硬件（Claude sync_2 校验） | 🆕 **`v1.2026.349`** | 🟣 `[T2系统联动]` · `TrickyStoreSync.java`, `ClaudeRiskCollector.java` |
| `TelephonyManager.isVoiceCapable` | `静态 · DEX` | 查询设备是否具备蜂窝语音通话能力（平板/手机形态布尔标志，非身份指纹） | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `InputMethodManager.getEnabledInputMethodList` | `静态 · DEX` | 读取已启用输入法列表（IdentityHooks 按海外白名单过滤并合成兜底） | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java]` · `IdentityHooks.java`, `PersonaSynth.java` |
| `InputMethodManager.getEnabledInputMethodSubtypeList` | `静态 · DEX` | 读取已启用输入法语言子类型（IdentityHooks 过滤中文/禁区子类型并合成兜底） | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java]` · `IdentityHooks.java`, `PersonaSynth.java` |
| `DatagramSocket.receive` | `静态 · DEX` | 接收 UDP/QUIC 探针回包并计算往返耗时（与 TCP/TLS 耗时交叉比对识别代理/VPN） | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java]` · `BodyguardHooks.java`, `BodyguardPolicy.java` |
| `DatagramSocket.send` | `静态 · DEX` | 发送 1200B GREASE QUIC Initial UDP 探针（0xC0 / 0x1A2A3A4A），探测代理是否仅转发 TCP 或存在 UDP 直连分流 | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java]` · `BodyguardHooks.java`, `BodyguardPolicy.java` |
| `ProxySelector.getDefault` | `静态 · DEX` | 读取 JVM 默认代理选择器（h37/d0 case 19 与 Proxy.NO_PROXY 证书交叉比对检测 MITM/代理） | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `ProxySelector.select` | `静态 · DEX` | 解析目标 URL 生效代理列表并拉取服务端证书（h37/d0 case 19 代理/MITM 检测） | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `libc: __system_property_find` | `静态 · ELF/JNI` | Native 层 Bionic 属性句柄查找（ChatGPT v1.2026.349 libopenai_system_properties.so 调用，cwpersona.c 完整覆写） | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Native]` · `cwpersona.c`, `NativeHooks.java` |
| `libc: __system_property_read` | `静态 · ELF/JNI` | Native 层 Bionic 属性读取（ChatGPT v1.2026.349 libopenai_system_properties.so 调用，cwpersona.c + SystemPropertiesHooks 双层覆写） | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java+Native]` · `cwpersona.c`, `SystemPropertiesHooks.java` |
| `libc: __system_property_read_callback` | `静态 · ELF/JNI` | Native 层 Bionic 属性回调读取（ChatGPT v1.2026.349 libopenai_system_properties.so 调用，cwpersona.c 完整覆写） | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Native]` · `cwpersona.c`, `NativeHooks.java` |
| `libc: getsockopt` | `静态 · ELF/JNI` | librust_services.so（RustSystem.socket）调用 getsockopt(TCP_INFO) 探本地 TUN Fake-IP 延迟【T1 可攻克：cwpersona.c hook_func Inline Hook】 | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Native]` · `cwpersona.c` |
| `CALL_PHONE` | `静态 · Manifest` | ChatGPT Dots 主动助手拨打电话业务权限（非风控指纹） | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `CREDENTIAL_MANAGER_QUERY_CANDIDATE_CREDENTIALS` | `静态 · Manifest` | Android 14+ Credential Manager 登录凭证候选查询权限（非风控指纹） | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `EXECUTE_APP_FUNCTIONS` | `静态 · Manifest` | Android 16+ AppFunctions 跨应用动作执行权限（ChatGPT Dots 主动 Agent 能力） | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `FOREGROUND_SERVICE_MEDIA_PLAYBACK` | `静态 · Manifest` | 前台语音播报服务权限 | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `MANAGE_ASSISTANT_AUDIO` | `静态 · Manifest` | 语音助手音频焦点管理权限（ChatGPT 语音/Dots 业务） | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `READ_CALL_LOG` | `静态 · Manifest` | ChatGPT Dots 主动助手读取通话记录业务权限（非风控指纹） | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `READ_SMS` | `静态 · Manifest` | ChatGPT Dots 主动助手读取短信业务权限（非风控指纹） | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `prop: ro.boot.flash.locked` | `静态 · ELF` | Bootloader 锁定状态属性（ChatGPT v1.2026.349 libpersonaintegrity.so 检测，SystemPropertiesHooks + cwpersona.c 对齐为 1） | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java+Native]` · `SystemPropertiesHooks.java`, `cwpersona.c` |
| `prop: ro.boot.vbmeta.device_state` | `静态 · ELF` | AVB vbmeta 设备锁定状态（ChatGPT v1.2026.349 libpersonaintegrity.so 检测，SystemPropertiesHooks + cwpersona.c 对齐为 locked） | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java+Native]` · `SystemPropertiesHooks.java`, `cwpersona.c` |
| `prop: ro.boot.verifiedbootstate` | `静态 · ELF` | Verified Boot 启动链颜色状态（ChatGPT v1.2026.349 libpersonaintegrity.so 检测，SystemPropertiesHooks + cwpersona.c 对齐为 green） | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java+Native]` · `SystemPropertiesHooks.java`, `cwpersona.c` |
| `prop: ro.build.version.codename` | `静态 · ELF` | 系统版本开发代号（正式版恒为 REL，libopenai_system_properties.so 读取，SystemPropertiesHooks + cwpersona.c 对齐为 REL） | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java+Native]` · `SystemPropertiesHooks.java`, `cwpersona.c` |
| `query: com.google.android.gms.tflite_dynamite` | `静态 · Manifest` | GMS TensorFlow Lite 动态模块查询（本地端侧推理组件） | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `query: com.samsung.android.app.notes` | `静态 · Manifest` | ChatGPT Dots 三星笔记连接器可见性查询 | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `query: com.samsung.android.app.reminder` | `静态 · Manifest` | ChatGPT Dots 三星提醒连接器可见性查询 | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `query: com.samsung.android.calendar` | `静态 · Manifest` | ChatGPT Dots 三星日历连接器可见性查询 | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `query: com.sec.android.app.clockpackage` | `静态 · Manifest` | ChatGPT Dots 三星时钟连接器可见性查询 | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `query: com.sec.android.gallery3d` | `静态 · Manifest` | ChatGPT Dots 三星相册连接器可见性查询 | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `query: com.tencent.mm` | `静态 · Manifest` | ChatGPT 分享/消息连接器包可见性声明（微信，应用列表隐身策略可按需隐藏） | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `query: com.viber.voip` | `静态 · Manifest` | ChatGPT 分享/消息连接器包可见性声明（Viber） | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `query: com.zing.zalo` | `静态 · Manifest` | ChatGPT 分享/消息连接器包可见性声明（Zalo） | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |

## 1.5 动态反射 VM 迁移信号台账（静态隐藏 / 运行时下发，原有 Hook 必须保留）

> 说明：`claude v1.261218.19` 将上一版硬编码调用迁入服务端 SHA-256 锁定反射清单（`h47.bc_`/`h47.c9`/`h47.bv` 513 opcodes），并非删除采集；以下信号由静态转入**动态反射 VM** 路径，原有 Xposed Hook 100% 继续生效。

<details><summary>展开 `claude` 转入动态反射 VM 的全部 2 项信号（`v1.261218.19` → `v1.261224.19`）</summary>

| 迁移信号 | 采集源（静/动） | 使用场景 / 备注 | 迁出版本 | ClaudeWilson 动作（持续生效） |
|---|---|---|---|---|
| `Settings.System.getString` | `动态 · 反射VM` *(SHA-256锁)* | 读取系统设置项（含 system_locales 语言配置） | 🔁 `v1.261224.19` 迁入VM | 🟢 `[Hook-Java]` · `IdentityHooks.java` |
| `libc: fopen` | `动态 · 反射VM` *(SHA-256锁)* | Native C 标准库打开文件（读 /proc/* 或配置文件） | 🔁 `v1.261224.19` 迁入VM | 🟢 `[Hook-Native]` · `cwpersona.c`, `NativeHooks.java` |

</details>

<details><summary>展开 `duet` 转入动态反射 VM 的全部 2 项信号（`v1.261218.17` → `v1.261223.17`）</summary>

| 迁移信号 | 采集源（静/动） | 使用场景 / 备注 | 迁出版本 | ClaudeWilson 动作（持续生效） |
|---|---|---|---|---|
| `Settings.System.getString` | `动态 · 反射VM` *(SHA-256锁)* | 读取系统设置项（含 system_locales 语言配置） | 🔁 `v1.261223.17` 迁入VM | 🟢 `[Hook-Java]` · `IdentityHooks.java` |
| `libc: fopen` | `动态 · 反射VM` *(SHA-256锁)* | Native C 标准库打开文件（读 /proc/* 或配置文件） | 🔁 `v1.261223.17` 迁入VM | 🟢 `[Hook-Native]` · `cwpersona.c`, `NativeHooks.java` |

</details>

<details><summary>展开 `chatgpt` 转入动态反射 VM 的全部 2 项信号（`v1.2026.300` → `v1.2026.349`）</summary>

| 迁移信号 | 采集源（静/动） | 使用场景 / 备注 | 迁出版本 | ClaudeWilson 动作（持续生效） |
|---|---|---|---|---|
| `MediaDrm.getPropertyByteArray` | `动态 · 反射VM` *(SHA-256锁)* | 读取 Widevine DRM 硬件设备唯一 ID（Segment 用于生成持久化 device.id） | 🔁 `v1.2026.349` 迁入VM | 🟢 `[Hook-Java]` · `IdentityHooks.java`, `PersonaSynth.java` |
| `Os.uname` | `动态 · 反射VM` *(SHA-256锁)* | 读取内核架构与内核版本字符串（Linux kernel release） | 🔁 `v1.2026.349` 迁入VM | 🟢 `[Hook-Java+Native]` · `RootArtifactHooks.java`, `RootArtifactPolicy.java`, `cwpersona.c` |

</details>

## 2. 设备硬件与系统属性（Build & SystemProperties）

| 采集项 / 信号 | 采集源（静/动） | 使用场景 / 备注 | claude (`v1.261224.19`) | duet (`v1.261223.17`) | chatgpt (`v1.2026.349`) | ClaudeWilson 动作 |
|---|---|---|---|---|---|---|
| `Build.VERSION.CODENAME` | `静态 · DEX` | 预览版代号（正式版恒为 REL），AndroidX 版本判断常用 | ✓ `v1.261113.19` | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` · `HookContext.java` |
| `Build.VERSION.INCREMENTAL` | `静态 · DEX` | 系统增量构建号，需与指纹末段保持一致 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BuildHooks.java` |
| `Build.VERSION.MEDIA_PERFORMANCE_CLASS` | `静态 · DEX` | 媒体性能等级（API 31+），音视频编解码能力适配 | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `Build.VERSION.PREVIEW_SDK_INT` | `静态 · DEX` | 预览版 SDK 增量值（正式版为 0），系统版本分支检查 | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `Build.VERSION.RELEASE` | `静态 · DEX` | Android 大版本号（如 15/16/17），需与指纹 :release/ 段严格一致 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BuildHooks.java` |
| `Build.VERSION.SDK_INT` | `静态 · DEX` | Android API 级别（如 35/36/37），框架特性分支与遥测 sdk-version 上报 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BuildHooks.java`, `HookContext.java` |
| `Build.VERSION.SDK_INT_FULL` | `静态 · DEX` | Android 16+ 细分 API 版本号（含次版本），新版本 SDK 兼容与遥测采集 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BuildHooks.java`, `HookContext.java` |
| `Build.VERSION.SECURITY_PATCH` | `静态 · DEX` | Android 安全补丁日期（YYYY-MM-DD），需与 Build.ID 年月一致 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | — | 🟢 `[Hook-Java]` · `BuildHooks.java` |
| `Build.BOARD` | `静态 · DEX` | 主板平台代号（如 sun / kalama / erd8845），配合硬件平台识别真机 | ✓ `v1.261210.19` | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BuildHooks.java` |
| `Build.BOOTLOADER` | `静态 · DEX` | Aligned with spoofed model when device model spoofing is enabled; untouched on native model | ✓ `v1.261210.19` | — | — | 🟢 `[Hook-Java+Native]` · `BuildHooks.java`, `SystemPropertiesHooks.java`, `PersonaSynth.java` |
| `Build.BRAND` | `静态 · DEX` | 设备品牌名，与指纹首段和机型画像联动校验 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BuildHooks.java` |
| `Build.CPU_ABI` | `静态 · DEX` | 主 CPU ABI（旧接口，arm64-v8a），原生库兼容检查 | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `Build.CPU_ABI2` | `静态 · DEX` | 备用 CPU ABI（旧接口），原生库兼容检查 | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `Build.DEVICE` | `静态 · DEX` | 设备硬件代号（如 caiman / pa3q），与系统指纹及分区校验强绑定 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BuildHooks.java` |
| `Build.DISPLAY` | `静态 · DEX` | 系统版本展示串，部分风控与崩溃日志采集 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BuildHooks.java` |
| `Build.FINGERPRINT` | `静态 · DEX` | 系统完整构建指纹，Firelog/Datadog/Sift 必报核心设备指纹 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BuildHooks.java` |
| `Build.HARDWARE` | `静态 · DEX` | 硬件平台标识（如 qcom / s5e8845 / caiman），用于真机与模拟器区分 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BuildHooks.java` |
| `Build.ID` | `静态 · DEX` | 系统构建编号（如 BP3A.250905.014），需与安全补丁年月保持一致 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BuildHooks.java` |
| `Build.MANUFACTURER` | `静态 · DEX` | 设备制造商（如 Google / samsung），用于设备画像与遥测上报 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BuildHooks.java` |
| `Build.MODEL` | `静态 · DEX` | 设备公开型号（如 Pixel 9 Pro / SM-S938B），风控与崩溃日志核心字段 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BuildHooks.java` |
| `Build.PRODUCT` | `静态 · DEX` | 固件产品名（含地区/渠道后缀如 pa3qxeea），用于机型与区域一致性校验 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BuildHooks.java` |
| `Build.SKU` | `静态 · DEX` | 硬件 SKU 编号（API 31+），ChatGPT 用于识别具体地区/硬件变体 | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java+Native]` · `BuildHooks.java`, `PersonaSynth.java`, `cwpersona.c` |
| `Build.SOC_MANUFACTURER` | `静态 · DEX` | SoC 芯片厂商（API 31+，如 QTI / Google / Samsung），用于芯片与机型一致性核验 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java+Native]` · `BuildHooks.java`, `PersonaSynth.java`, `cwpersona.c` |
| `Build.SOC_MODEL` | `静态 · DEX` | SoC 芯片型号（API 31+，如 SM8750 / Tensor G4），识别旗舰/中端硬件画像 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java+Native]` · `BuildHooks.java`, `PersonaSynth.java`, `cwpersona.c` |
| `Build.SUPPORTED_64_BIT_ABIS` | `静态 · DEX` | Dead Android < 11 low-RAM WebView ABI guard (k76/gz, SDK_INT < 30 unreachable on minSdk=32); no persona leak | ✓ `v1.261207.19` | — | — | ⚪ `[已归档噪音]` |
| `Build.SUPPORTED_ABIS` | `静态 · DEX` | CPU 支持架构列表（arm64-v8a 等），加载原生库与区分 x86 模拟器 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `Build.TAGS` | `静态 · DEX` | 固件签名标签（release-keys vs test-keys），检测第三方/测试 ROM 痕迹 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BuildHooks.java` |
| `Build.TIME` | `静态 · DEX` | 固件编译时间戳，部分遥测/日志辅助字段 | ✓ `v1.261113.19` | — | — | ⚪ `[已归档噪音]` |
| `Build.TYPE` | `静态 · DEX` | 固件构建类型（user vs userdebug/eng），检测工程/调试系统 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BuildHooks.java` |
| `Build.getFingerprintedPartitions` | `静态 · DEX` | 枚举 system/vendor/product 等分区指纹列表（API 29+），检测刷机分区错配 | ✓ `v1.261113.19` | — | — | 🟢 `[Hook-Java]` · `BuildHooks.java`, `PersonaSynth.java` |
| `Build.getRadioVersion` | `静态 · DEX` | Aligned with spoofed model baseband when device model spoofing is enabled; untouched on native model | ✓ `v1.261210.19` | — | — | 🟢 `[Hook-Java+Native]` · `BuildHooks.java`, `SystemPropertiesHooks.java`, `PersonaSynth.java` |
| `SystemProperties.get` | `静态 · DEX` | 读取底层 Android 系统属性（ro.*/gsm.* 等），绕过 Build 静态字段时常用 | — | — | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java+Native]` · `SystemPropertiesHooks.java`, `cwpersona.c` |
| `prop: ro.boot.flash.locked` | `静态 · ELF` | Bootloader 锁定状态属性（ChatGPT v1.2026.349 libpersonaintegrity.so 检测，SystemPropertiesHooks + cwpersona.c 对齐为 1） | — | — | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java+Native]` · `SystemPropertiesHooks.java`, `cwpersona.c` |
| `prop: ro.boot.vbmeta.device_state` | `静态 · ELF` | AVB vbmeta 设备锁定状态（ChatGPT v1.2026.349 libpersonaintegrity.so 检测，SystemPropertiesHooks + cwpersona.c 对齐为 locked） | — | — | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java+Native]` · `SystemPropertiesHooks.java`, `cwpersona.c` |
| `prop: ro.boot.verifiedbootstate` | `静态 · ELF` | Verified Boot 启动链颜色状态（ChatGPT v1.2026.349 libpersonaintegrity.so 检测，SystemPropertiesHooks + cwpersona.c 对齐为 green） | — | — | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java+Native]` · `SystemPropertiesHooks.java`, `cwpersona.c` |
| `prop: ro.build.backported_fixes.alias_bitset.long_list` | `静态 · DEX` | AndroidX/框架读取系统已回合修复补丁位图（非风控身份） | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `prop: ro.build.changelist` | `静态 · ELF` | 原生层读取系统构建变更号（libvoice_io.so 读取，改机型时 SystemPropertiesHooks + cwpersona.c 对齐至 VERSION.INCREMENTAL） | ✓ `v1.261117.19` | ✓ `v1.261218.17` | — | 🟢 `[Hook-Java+Native]` · `SystemPropertiesHooks.java`, `cwpersona.c` |
| `prop: ro.build.date.utc` | `静态 · DEX` | 固件构建 UTC 时间戳，ChatGPT 原生/基础库版本特征读取 | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java+Native]` · `SystemPropertiesHooks.java`, `BuildHooks.java`, `cwpersona.c` |
| `prop: ro.build.version.codename` | `静态 · ELF` | 系统版本开发代号（正式版恒为 REL，libopenai_system_properties.so 读取，SystemPropertiesHooks + cwpersona.c 对齐为 REL） | — | — | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java+Native]` · `SystemPropertiesHooks.java`, `cwpersona.c` |
| `prop: ro.build.version.sdk` | `静态 · ELF` | 系统属性中的 API 版本号，native/Java 层版本一致性核验 | ✓ `v1.261117.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java+Native]` · `SystemPropertiesHooks.java`, `cwpersona.c` |
| `prop: ro.hardware.chipname` | `静态 · ELF` | 原生层读取 SoC 芯片名（libvoice_io.so Oboe 读取，改机型时 SystemPropertiesHooks + cwpersona.c 对齐至 ro.soc.model） | ✓ `v1.261117.19` | ✓ `v1.261218.17` | — | 🟢 `[Hook-Java+Native]` · `SystemPropertiesHooks.java`, `cwpersona.c` |
| `prop: ro.product.manufacturer` | `静态 · ELF` | 系统属性中的设备制造商，用于原生层设备型号校验 | ✓ `v1.261117.19` | ✓ `v1.261218.17` | — | 🟢 `[Hook-Java+Native]` · `SystemPropertiesHooks.java`, `cwpersona.c` |
| `prop: ro.soc.manufacturer` | `静态 · ELF` | 原生层读取 SoC 芯片厂商系统属性（librust_services.so 硬件画像，已由 SystemPropertiesHooks+cwpersona.c 覆盖） | ✓ `v1.261218.19` | ✓ `v1.261218.17` | — | 🟢 `[Hook-Java+Native]` · `SystemPropertiesHooks.java`, `cwpersona.c` |
| `prop: ro.soc.model` | `静态 · ELF` | 原生层读取 SoC 芯片型号系统属性（librust_services.so 硬件画像，已由 SystemPropertiesHooks+cwpersona.c 覆盖） | ✓ `v1.261218.19` | ✓ `v1.261218.17` | — | 🟢 `[Hook-Java+Native]` · `SystemPropertiesHooks.java`, `cwpersona.c` |
| `prop: ro.vendor.api_level` | `静态 · DEX` | Vendor 分区 API 级别，硬件/媒体兼容适配属性 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |

## 3. SIM 卡与蜂窝运营商（Telephony & Subscription）

| 采集项 / 信号 | 采集源（静/动） | 使用场景 / 备注 | claude (`v1.261224.19`) | duet (`v1.261223.17`) | chatgpt (`v1.2026.349`) | ClaudeWilson 动作 |
|---|---|---|---|---|---|---|
| `SubscriptionManager.getDefaultDataSubscriptionId` | `静态 · DEX` | 获取默认数据卡 subId（Voice SDK 切网门控句柄，不含地区身份） | ✓ `v1.261117.19` | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `SubscriptionManager.getDefaultSmsSubscriptionId` | `静态 · DEX` | 获取默认短信卡 subId，ChatGPT 短信相关能力辅助 | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `SubscriptionManager.getDefaultSubscriptionId` | `静态 · DEX` | Local integer subscription id only; all carrier/region fields are hooked | ✓ `v1.261210.19` | — | — | ⚪ `[已归档噪音]` |
| `SubscriptionManager.isValidSubscriptionId` | `静态 · DEX` | 校验 subId 合法性辅助函数 | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `TelephonyManager.createForSubscriptionId` | `静态 · DEX` | 按默认数据卡 subId 创建 TelephonyManager 实例（创建后仍受 TelephonyHooks 拦截） | ✓ `v1.261117.19` | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `TelephonyManager.getCallState` | `静态 · DEX` | 监听系统通话状态（空闲/响铃/通话中），语音聊天中断与音频焦点控制 | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `TelephonyManager.getCardIdForDefaultEuicc` | `静态 · DEX` | Local eUICC card slot index integer; no carrier/region leak | ✓ `v1.261210.19` | — | — | ⚪ `[已归档噪音]` |
| `TelephonyManager.getDataNetworkType` | `静态 · DEX` | 读取当前数据网络制式（5G NR / LTE 等），用于网络质量遥测 | 🆕 **`v1.261224.19`** | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `TelephonyManager.getManufacturerCode` | `静态 · DEX` | 读取设备 IMEI/MEID 制造商识别码（h47/g64.c5 与 getTypeAllocationCode 并列，已由 TelephonyHooks.java 覆写） | ✓ `v1.261218.19` | — | — | 🟢 `[Hook-Java]` · `TelephonyHooks.java` |
| `TelephonyManager.getNetworkCountryIso` | `静态 · DEX` | 读取当前基站国家代码，检测跨境漫游或地区错配 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `TelephonyHooks.java` |
| `TelephonyManager.getNetworkOperator` | `静态 · DEX` | 读取当前注册基站 MCC+MNC，校验拜访网络与 SIM 地区是否一致 | ✓ `v1.261113.19` | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `TelephonyHooks.java` |
| `TelephonyManager.getNetworkOperatorName` | `静态 · DEX` | 读取当前注册网络运营商名，遥测与网络指标上报 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `TelephonyHooks.java` |
| `TelephonyManager.getNetworkType` | `静态 · DEX` | 读取蜂窝网络类型（旧接口），网络质量指标 | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `TelephonyManager.getPhoneType` | `静态 · DEX` | Datadog RUM 仅判 getPhoneType()==0 区分手机与平板形态，不涉运营商/地区 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `TelephonyManager.getSignalStrength` | `静态 · DEX` | 读取当前蜂窝信号格数/强度，语音通话质量诊断 | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `TelephonyManager.getSimCarrierId` | `静态 · DEX` | 读取 Android Carrier ID（整型），精确识别运营商实体 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `TelephonyHooks.java` |
| `TelephonyManager.getSimCarrierIdName` | `静态 · DEX` | 读取运营商规范名称，Claude 遥测明确读取点之一 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `TelephonyHooks.java` |
| `TelephonyManager.getSimCountryIso` | `静态 · DEX` | 读取 SIM 卡国家代码（ISO-2，如 kr/us/jp），核心地区判定依据 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `TelephonyHooks.java` |
| `TelephonyManager.getSimOperator` | `静态 · DEX` | 读取 SIM 卡 MCC+MNC（如 45005），核心地区与运营商归属信号 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `TelephonyHooks.java` |
| `TelephonyManager.getSimSpecificCarrierId` | `静态 · DEX` | 读取细分 MVNO/子品牌 Carrier ID（API 29+），ChatGPT 运营商识别 | ✓ `v1.261210.19` | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `TelephonyHooks.java` |
| `TelephonyManager.getSimSpecificCarrierIdName` | `静态 · DEX` | 读取细分 MVNO/子品牌运营商名称（API 29+），ChatGPT 运营商识别 | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `TelephonyHooks.java` |
| `TelephonyManager.getSimState` | `静态 · DEX` | ChatGPT (kaf) 仅在 getSimState()==5 (READY) 时上报 simOperator；无卡设备可按需 Hook 返 5 | ✓ `v1.261207.19` | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `TelephonyHooks.java` |
| `TelephonyManager.getSubscriptionId` | `静态 · DEX` | ChatGPT 3DS2 支付风控模块 (gxw) 字段 A145（仅整型槽位号）；同模块 A138/139/141/142/153/154/155 均已 Hook | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `TelephonyManager.getTypeAllocationCode` | `静态 · DEX` | Returns null when device model spoofing is active to avoid real hardware IMEI-TAC mismatch | ✓ `v1.261210.19` | — | — | 🟢 `[Hook-Java]` · `TelephonyHooks.java` |
| `TelephonyManager.isDataEnabled` | `静态 · DEX` | 检查移动数据总开关状态（Voice SDK 切网判断，不涉身份） | ✓ `v1.261117.19` | — | — | ⚪ `[已归档噪音]` |
| `TelephonyManager.isNetworkRoaming` | `静态 · DEX` | 检查网络是否处于漫游态（Claude 1.261117.19 Voice SDK 新增），防止境外漫游卡穿帮 | ✓ `v1.261117.19` | — | — | 🟢 `[Hook-Java+Native]` · `TelephonyHooks.java`, `SystemBuild.java`, `PersonaPanel.java` |
| `TelephonyManager.isRttSupported` | `静态 · DEX` | 检测是否支持实时文本（RTT）通话特性 | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `TelephonyManager.isSmsCapable` | `静态 · DEX` | 检测设备是否具备短信收发能力 | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `TelephonyManager.isVoiceCapable` | `静态 · DEX` | 查询设备是否具备蜂窝语音通话能力（平板/手机形态布尔标志，非身份指纹） | — | — | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `TelephonyManager.registerTelephonyCallback` | `静态 · DEX` | Media3/ExoPlayer 区分 4G/5G NSA 用于音视频码率适配，不涉风控身份 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `TelephonyManager.unregisterTelephonyCallback` | `静态 · DEX` | Media3/ExoPlayer 配套注销网络类型回调 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |

## 4. 身份、语言、时区、安装来源与 DRM（Identity & Locale）

| 采集项 / 信号 | 采集源（静/动） | 使用场景 / 备注 | claude (`v1.261224.19`) | duet (`v1.261223.17`) | chatgpt (`v1.2026.349`) | ClaudeWilson 动作 |
|---|---|---|---|---|---|---|
| `LocaleManager.getApplicationLocales` | `静态 · DEX` | 读取单应用独立语言设置（API 33+），ChatGPT 区域与界面语言判定 | — | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `IdentityHooks.java` |
| `LocaleManager.getSystemLocales` | `静态 · DEX` | 读取系统级首选语言列表（API 33+），区域与语言一致性核心信号 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `IdentityHooks.java` |
| `LocaleManager.setApplicationLocales` | `静态 · DEX` | 应用内切换自身界面语言（写操作，非采集） | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `InstallSourceInfo.getInitiatingPackageName` | `静态 · DEX` | 读取发起安装的来源包名（IdentityHooks 统一伪装为 com.android.vending） | — | ✓ `v1.261218.17` | — | 🟢 `[Hook-Java]` · `IdentityHooks.java` |
| `InstallSourceInfo.getInstallingPackageName` | `静态 · DEX` | 从 InstallSourceInfo 提取实际安装器包名（检查非侧载） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `IdentityHooks.java` |
| `MediaDrm.getPropertyByteArray` | `静态 · DEX` | 读取 Widevine DRM 硬件设备唯一 ID（Segment 用于生成持久化 device.id） | ✓ `v1.261211.19` | — | — | 🟢 `[Hook-Java]` · `IdentityHooks.java`, `PersonaSynth.java` |
| `MediaDrm.getPropertyString` | `静态 · DEX` | 读取 Widevine DRM 安全等级/厂商属性（硬件级标识） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | — | 🟢 `[Hook-Java]` · `IdentityHooks.java` |
| `LocaleList.equals` | `静态 · DEX` | 比较两个语言列表是否相等（数据结构辅助方法） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `LocaleList.forLanguageTags` | `静态 · DEX` | 按语言标签构造 LocaleList 工具方法 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `LocaleList.get` | `静态 · DEX` | 读取 LocaleList 指定索引元素（数据结构辅助方法） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `LocaleList.getAdjustedDefault` | `静态 · DEX` | 读取调整后的默认语言列表（同受 LocaleList 钩子约束） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `IdentityHooks.java` |
| `LocaleList.getDefault` | `静态 · DEX` | 读取进程默认语言列表，与 Locale.getDefault 协同上报 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `IdentityHooks.java` |
| `LocaleList.hashCode` | `静态 · DEX` | 语言列表哈希值（数据结构辅助方法） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `LocaleList.isEmpty` | `静态 · DEX` | 判断语言列表是否为空（数据结构辅助方法） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `LocaleList.setDefault` | `静态 · DEX` | 应用内设置进程语言列表（写操作） | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `LocaleList.size` | `静态 · DEX` | 读取语言列表长度（数据结构辅助方法） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `LocaleList.toLanguageTags` | `静态 · DEX` | 序列化为 BCP-47 标签串（如 en-US） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `LocaleList.toString` | `静态 · DEX` | 语言列表字符串化（日志辅助） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `Settings.Secure.getInt` | `静态 · DEX` | 读取定位模式/安全设置整型值（如 location_mode） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `LocationHooks.java` |
| `Settings.Secure.getString` | `静态 · DEX` | 读取 android_id（SSAID）等安全设置，核心持久化设备标识 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `IdentityHooks.java`, `LocationHooks.java` |
| `Settings.System.getInt` | `静态 · DEX` | 读取屏幕亮度/字体缩放等常规 UI 系统设置 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `Reader.getName` | `静态 · DEX` | 读取 OMAPI 安全元件读卡器名称（SIM1/eSE1 等，区分真实旗舰硬件与模拟器/双卡状态） | ✓ `v1.261218.19` | — | — | 🟢 `[Hook-Java]` · `IdentityHooks.java` |
| `SEService.getReaders` | `静态 · DEX` | 通过 Open Mobile API (OMAPI) 枚举硬件安全元件槽位（SIM1/SIM2/eSE1，h47/bt 硬件真机特征探测） | ✓ `v1.261218.19` | — | — | 🟢 `[Hook-Java]` · `IdentityHooks.java` |
| `InputMethodManager.getCurrentInputMethodSubtype` | `静态 · DEX` | 读取当前活跃输入法语言子类型（IdentityHooks 清洗） | ✓ `v1.261211.19` | ✓ `v1.261218.17` | — | 🟢 `[Hook-Java]` · `IdentityHooks.java`, `PersonaSynth.java` |
| `InputMethodManager.getEnabledInputMethodList` | `静态 · DEX` | 读取已启用输入法列表（IdentityHooks 按海外白名单过滤并合成兜底） | ✓ `v1.261211.19` | ✓ `v1.261218.17` | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java]` · `IdentityHooks.java`, `PersonaSynth.java` |
| `InputMethodManager.getEnabledInputMethodSubtypeList` | `静态 · DEX` | 读取已启用输入法语言子类型（IdentityHooks 过滤中文/禁区子类型并合成兜底） | ✓ `v1.261211.19` | ✓ `v1.261218.17` | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java]` · `IdentityHooks.java`, `PersonaSynth.java` |

## 5. 定位、Wi-Fi、蓝牙与传感器（Location, Wi-Fi, BLE & Sensors）

| 采集项 / 信号 | 采集源（静/动） | 使用场景 / 备注 | claude (`v1.261224.19`) | duet (`v1.261223.17`) | chatgpt (`v1.2026.349`) | ClaudeWilson 动作 |
|---|---|---|---|---|---|---|
| `BluetoothAdapter.closeProfileProxy` | `静态 · DEX` | 释放蓝牙音频协议代理 | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `BluetoothAdapter.getBondedDevices` | `静态 · DEX` | 读取已配对蓝牙设备列表（蓝牙耳机路由 + 设备环境特征） | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BleHooks.java` |
| `BluetoothAdapter.getProfileProxy` | `静态 · DEX` | 获取蓝牙音频/HFP 协议代理，用于语音通话切换蓝牙耳机 | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BleHooks.java` |
| `BluetoothAdapter.isOffloadedScanBatchingSupported` | `静态 · DEX` | Bluetooth LE hardware capability flag; non-persona | ✓ `v1.261210.19` | — | — | ⚪ `[已归档噪音]` |
| `BluetoothDevice.getAddress` | `静态 · DEX` | 读取蓝牙设备 MAC 地址（合成配对设备已自带虚拟 MAC） | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BleHooks.java` |
| `BluetoothDevice.getBluetoothClass` | `静态 · DEX` | 判断蓝牙设备类别（耳机/车载/外设，音频路由用） | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `BluetoothDevice.getName` | `静态 · DEX` | 读取配对蓝牙设备名称（语音选设备 + 环境特征） | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BleHooks.java` |
| `SensorManager.getAngleChange` | `静态 · DEX` | Compose UI 倾斜/视差动画（e99.bc_），非风控身份信号 | ✓ `v1.261218.19` | 🆕 **`v1.261223.17`** | — | ⚪ `[已归档噪音]` |
| `SensorManager.getDefaultSensor` | `静态 · DEX` | 获取指定类型传感器句柄 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `SensorManager.getOrientation` | `静态 · DEX` | 根据旋转矩阵计算设备朝向角度（相机/AR/UI 方向用） | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `SensorManager.getRotationMatrixFromVector` | `静态 · DEX` | Compose UI 旋转向量矩阵计算（e99.bc_），非风控身份信号 | ✓ `v1.261218.19` | 🆕 **`v1.261223.17`** | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `SensorManager.getSensorList` | `静态 · DEX` | 枚举设备硬件传感器列表（改机型时 SensorHooks 按目标旗舰 SoC 对齐 mName/mVendor） | ✓ `v1.261127.19` | — | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java]` · `SensorHooks.java`, `PersonaSynth.java` |
| `SensorManager.registerListener` | `静态 · DEX` | 注册加速度/陀螺仪/光感等传感器监听（区分真机与无传感器模拟器） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `SensorHooks.java` |
| `SensorManager.remapCoordinateSystem` | `静态 · DEX` | 坐标系重映射（纯数学工具） | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `SensorManager.unregisterListener` | `静态 · DEX` | 注销传感器监听 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `SensorHooks.java` |
| `Location.getLatitude` | `静态 · DEX` | 读取定位纬度（开启定位人设后，LocationHooks 注入的合成 Location 直接由此方法返回伪装纬度） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `LocationHooks.java`, `SystemLocationHooks.java` |
| `Location.getLongitude` | `静态 · DEX` | 读取定位经度（开启定位人设后，LocationHooks 注入的合成 Location 直接由此方法返回伪装经度） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `LocationHooks.java`, `SystemLocationHooks.java` |
| `Location.isFromMockProvider` | `静态 · DEX` | 检测模拟定位标记（旧版反作弊接口） | ✓ `v1.261113.19` | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `LocationHooks.java` |
| `Location.isMock` | `静态 · DEX` | 检测定位是否来自模拟定位器（API 31+ 反作弊检查） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `LocationHooks.java` |
| `LocationManager.getLastKnownLocation` | `静态 · DEX` | 读取系统最近一次缓存定位坐标，用于位置风控与本地服务 | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `LocationHooks.java`, `SystemLocationHooks.java` |
| `LocationManager.isLocationEnabled` | `静态 · DEX` | 检查系统定位总开关是否开启 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `LocationHooks.java` |
| `LocationManager.isProviderEnabled` | `静态 · DEX` | 检查 GPS / Network 定位源是否可用 | ✓ `v1.261113.19` | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `LocationHooks.java` |
| `WifiInfo.getRssi` | `静态 · DEX` | 读取当前 Wi-Fi 信号强度（已由 WifiHooks 构造合成对象覆盖） | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `WifiHooks.java` |
| `WifiInfo.getSSID` | `静态 · DEX` | 读取当前 Wi-Fi 名称（已由 WifiHooks 构造合成对象覆盖） | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `WifiHooks.java` |
| `WifiManager.createWifiLock` | `静态 · DEX` | 语音通话期间申请保持 Wi-Fi 活跃锁（非采集） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | — | ⚪ `[已归档噪音]` |
| `WifiManager.getConnectionInfo` | `静态 · DEX` | 读取当前连接 Wi-Fi 信息（SSID/BSSID/RSSI），环境画像信号 | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `WifiHooks.java` |
| `WifiManager.setWifiEnabled` | `静态 · DEX` | 旧版 Wi-Fi 开关接口引用（Android 10+ 已失效） | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |

## 6. 网络、VPN、代理与接口（Network & Connectivity）

| 采集项 / 信号 | 采集源（静/动） | 使用场景 / 备注 | claude (`v1.261224.19`) | duet (`v1.261223.17`) | chatgpt (`v1.2026.349`) | ClaudeWilson 动作 |
|---|---|---|---|---|---|---|
| `ConnectivityManager.getActiveNetwork` | `静态 · DEX` | 获取当前活跃网络句柄，配合 NetworkCapabilities 判网 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `ConnectivityManager.getAllNetworks` | `静态 · DEX` | 枚举所有活跃网络句柄（含检测并存的 VPN/蜂窝网络） | ✓ `v1.261207.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `ConnectivityManager.getDefaultProxy` | `静态 · DEX` | 读取系统全局 HTTP 代理配置，检测代理抓包/分流 | ✓ `v1.261210.19` | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `ConnectivityManager.getLinkProperties` | `静态 · DEX` | Claude(代理检查) 与 ChatGPT(VPN/代理/PrivateDNS/LiveKit 网卡检测) 共用入口；返回对象的接口名/代理/IPv6/路由已由 NetworkHooks 清洗 | ✓ `v1.261117.19` | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `ConnectivityManager.getNetworkCapabilities` | `静态 · DEX` | 查询网络能力与传输类型（VPN / Wi-Fi / 蜂窝） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `LinkProperties.getDnsServers` | `静态 · DEX` | 读取当前链路 DNS 服务器列表 | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `LinkProperties.getDomains` | `静态 · DEX` | 读取当前网络链路 DNS 搜索域（ChatGPT v1.2026.349 新增，NetworkHooks 在隧道接口强制返 null 防 VPN 域名泄漏） | — | — | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `LinkProperties.getHttpProxy` | `静态 · DEX` | 读取链路级 HTTP 代理配置（Claude 1.261117.19 新增检查点） | ✓ `v1.261117.19` | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `LinkProperties.getInterfaceName` | `静态 · DEX` | 读取当前网卡名（如 tun0 / wlan0），检测 VPN 虚拟网卡 | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `LinkProperties.getLinkAddresses` | `静态 · DEX` | 读取链路本机 IPv4/IPv6 地址，核对 IPv6 前缀与出口地区一致性 | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `LinkProperties.getRoutes` | `静态 · DEX` | 读取路由表条目，检测 VPN 全流量路由特征 | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `Network.bindSocket` | `静态 · DEX` | 将原始 Socket 绑定至指定底层 Network 句柄（绕过默认路由/VPN 路由校验） | ✓ `v1.261218.19` | — | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `Network.openConnection` | `静态 · DEX` | 绑定指定底层 android.net.Network 请求 /cdn-cgi/trace（Proxy.NO_PROXY，h47/cg 绕过 VPN 探测真实物理出口 IP） | ✓ `v1.261218.19` | — | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `NetworkCapabilities.hasCapability` | `静态 · DEX` | 检查 NET_CAPABILITY_NOT_VPN / VALIDATED 等网络能力标记 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `NetworkCapabilities.hasTransport` | `静态 · DEX` | 检查是否存在 TRANSPORT_VPN 等传输通道，核心 VPN 检测点 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `DatagramSocket.connect` | `静态 · DEX` | 建立原始 UDP Socket 直连目标端点（h37/d0 case 20 发 1200B GREASE QUIC Initial 探针测 UDP 延迟与泄漏） | ✓ `v1.261218.19` | ✓ `v1.261218.17` | — | 🟢 `[Hook-Java]` · `BodyguardHooks.java`, `BodyguardPolicy.java` |
| `DatagramSocket.receive` | `静态 · DEX` | 接收 UDP/QUIC 探针回包并计算往返耗时（与 TCP/TLS 耗时交叉比对识别代理/VPN） | ✓ `v1.261218.19` | ✓ `v1.261218.17` | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java]` · `BodyguardHooks.java`, `BodyguardPolicy.java` |
| `DatagramSocket.send` | `静态 · DEX` | 发送 1200B GREASE QUIC Initial UDP 探针（0xC0 / 0x1A2A3A4A），探测代理是否仅转发 TCP 或存在 UDP 直连分流 | ✓ `v1.261218.19` | ✓ `v1.261218.17` | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java]` · `BodyguardHooks.java`, `BodyguardPolicy.java` |
| `NetworkInterface.getByName` | `静态 · DEX` | 按网卡名查询接口详情 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | — | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `NetworkInterface.getInetAddresses` | `静态 · DEX` | 获取网卡绑定的全部 IPv4/IPv6 地址（防本机真实 IPv6 泄漏归属地） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | — | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `NetworkInterface.getInterfaceAddresses` | `静态 · DEX` | 枚举网卡全部 IPv4/IPv6 接口地址（Claude 1.261207.19 新增，防止暴露 tun0/VPN 虚拟网段与真实 IPv6） | ✓ `v1.261207.19` | — | — | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `NetworkInterface.getNetworkInterfaces` | `静态 · DEX` | 枚举所有本机网卡（检测 tun0/wg0 及获取本机 IPv6 地址） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | — | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `ProxySelector.getDefault` | `静态 · DEX` | 读取 JVM 默认代理选择器（h37/d0 case 19 与 Proxy.NO_PROXY 证书交叉比对检测 MITM/代理） | ✓ `v1.261218.19` | ✓ `v1.261218.17` | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java]` · `NetworkHooks.java` |
| `ProxySelector.select` | `静态 · DEX` | 解析目标 URL 生效代理列表并拉取服务端证书（h37/d0 case 19 代理/MITM 检测） | ✓ `v1.261218.19` | ✓ `v1.261218.17` | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java]` · `NetworkHooks.java` |

## 7. Root、调试、ADB、路径与 Native `.so`（Root / Cloak / ELF）

| 采集项 / 信号 | 采集源（静/动） | 使用场景 / 备注 | claude (`v1.261224.19`) | duet (`v1.261223.17`) | chatgpt (`v1.2026.349`) | ClaudeWilson 动作 |
|---|---|---|---|---|---|---|
| `PackageManager.getApplicationInfo` | `静态 · DEX` | 按包名查询应用元信息，常用于探测敏感包存在性 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `IdentityHooks.java` |
| `PackageManager.getInstallSourceInfo` | `静态 · DEX` | 读取应用安装来源（API 30+，检查是否来自 Google Play 商店） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `IdentityHooks.java` |
| `PackageManager.getInstalledApplications` | `静态 · DEX` | Claude (a40.m) 全量调用 getInstalledApplications(0) 枚举已装包；已由 IdentityHooks 过滤本模块与 18 个 Root/LSPosed/Shizuku 包 | ✓ `v1.261117.19` | — | — | 🟢 `[Hook-Java]` · `IdentityHooks.java` |
| `PackageManager.getInstallerPackageName` | `静态 · DEX` | 读取安装器包名（旧接口，检查 com.android.vending） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `IdentityHooks.java` |
| `PackageManager.getPackageInfo` | `静态 · DEX` | 按包名查询应用版本/签名/是否安装，常用于探测 Root/LSPosed/Shizuku 管理器 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `IdentityHooks.java` |
| `PackageManager.hasSystemFeature` | `静态 · DEX` | 查询设备硬件特性（StrongBox / 生物识别 / NFC / 摄像头等） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `PackageManager.queryIntentActivities` | `静态 · DEX` | 按 Intent 查询可响应应用（分享面板 + 间接探测已装应用） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `IdentityHooks.java` |
| `Debug.isDebuggerConnected` | `静态 · DEX` | 反调试检查：判断当前进程是否附加了 Java 调试器 | ✓ `v1.261113.19` | 🆕 **`v1.261223.17`** | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `RootArtifactHooks.java` |
| `Debug.waitingForDebugger` | `静态 · DEX` | 反调试检查：判断进程是否在等待调试器连接 | ✓ `v1.261113.19` | 🆕 **`v1.261223.17`** | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `RootArtifactHooks.java` |
| `ParcelFileDescriptor.fromSocket` | `静态 · DEX` | h37/d0 case 18 将直连 Socket 转为 fd 供 RustSystem.socket(TCP_INFO) 探测【随 T1 getsockopt 一并攻克】 | ✓ `v1.261218.19` | — | — | 🟢 `[Hook-Native]` · `cwpersona.c` |
| `ParcelFileDescriptor.getFd` | `静态 · DEX` | h37/d0 case 18 提取原生 fd 供 RustSystem.socket(TCP_INFO) 探测【随 T1 getsockopt 一并攻克】 | ✓ `v1.261218.19` | ✓ `v1.261218.17` | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Native]` · `cwpersona.c` |
| `Settings.Global.getInt` | `静态 · DEX` | 读取全局系统开关（含 adb_enabled USB 调试与开发者选项） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `RootArtifactHooks.java` |
| `Settings.Global.getLong` | `静态 · DEX` | 读取全局长整型系统配置 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | — | 🟢 `[Hook-Java]` · `RootArtifactHooks.java` |
| `Settings.Global.getString` | `静态 · DEX` | 读取全局字符串配置（含代理/ADB 相关键） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `RootArtifactHooks.java` |
| `KeyGenParameterSpec.Builder.setAttestationChallenge` | `静态 · DEX` | 发起硬件 TEE KeyStore 证书链证明（验证 BL 锁与系统完整性） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | 🆕 **`v1.2026.349`** | 🟣 `[T2系统联动]` · `TrickyStoreSync.java`, `ClaudeRiskCollector.java`, `Attest.java` |
| `KeyGenParameterSpec.Builder.setDevicePropertiesAttestationIncluded` | `静态 · DEX` | 开启 Android 12+ 第二档硬件证明（签出 Brand/Manufacturer/Device/Product/Model 5 个 SKU 字段，Claude 仅在注册/登录/内购命中任务时触发） | ✓ `v1.261211.19` | — | — | 🟣 `[T2系统联动]` · `TrickyStoreSync.java`, `ClaudeRiskCollector.java`, `ClaudeChecklist.java` |
| `KeyGenParameterSpec.Builder.setIsStrongBoxBacked` | `静态 · DEX` | 请求独立安全芯片（StrongBox）签发密钥证明 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | 🆕 **`v1.2026.349`** | 🟣 `[T2系统联动]` · `TrickyStoreSync.java`, `Attest.java` |
| `KeyInfo.getSecurityLevel` | `静态 · DEX` | 查询密钥所在安全级别（Software / TEE / StrongBox） | ✓ `v1.261211.19` | ✓ `v1.261218.17` | 🆕 **`v1.2026.349`** | 🟣 `[T2系统联动]` · `TrickyStoreSync.java`, `ClaudeRiskCollector.java` |
| `KeyInfo.isInsideSecureHardware` | `静态 · DEX` | 检查密钥是否存于 TEE/StrongBox 安全硬件（Claude sync_2 校验） | ✓ `v1.261211.19` | — | 🆕 **`v1.2026.349`** | 🟣 `[T2系统联动]` · `TrickyStoreSync.java`, `ClaudeRiskCollector.java` |
| `Os.access` | `静态 · DEX` | 底层 POSIX 文件存在性探测，常用于探测 /system/bin/su 等 Root 路径 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | — | 🟢 `[Hook-Java]` · `RootArtifactHooks.java` |
| `Os.getenv` | `静态 · DEX` | 读取进程环境变量（如 PATH 扫 su 或代理环境变量） | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `RootArtifactHooks.java` |
| `Os.open` | `静态 · DEX` | 底层 POSIX 打开文件（Claude 1.261117.19 新增），用于读文件或探测路径 | ✓ `v1.261117.19` | ✓ `v1.261218.17` | — | 🟢 `[Hook-Java]` · `RootArtifactHooks.java` |
| `Os.stat` | `静态 · DEX` | 底层 POSIX 查询文件元信息，常用于检测 su / magisk 路径 | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `RootArtifactHooks.java` |
| `Os.uname` | `静态 · DEX` | 读取内核架构与内核版本字符串（Linux kernel release） | ✓ `v1.261127.19` | — | — | 🟢 `[Hook-Java+Native]` · `RootArtifactHooks.java`, `RootArtifactPolicy.java`, `cwpersona.c` |
| `RustSystem.adapter` | `静态 · ELF/JNI` | 原生 Rust JNI（librust_services.so@0x294ab8）：dlopen(libvulkan.so) 调 vkGetPhysicalDeviceProperties2 采 GPU 指纹【T1 可攻克：cwpersona.c Inline Hook Vulkan + Java JNI 兜底】 | ✓ `v1.261218.19` | — | — | 🟢 `[Hook-Native]` · `cwpersona.c`, `NativeHooks.java`, `PersonaSynth.java` |
| `RustSystem.socket` | `静态 · ELF/JNI` | 原生 Rust JNI（librust_services.so@0x2ae704）：getsockopt(IPPROTO_TCP=6, TCP_INFO=11) 采内核 tcpi_rtt【T1 可攻克：cwpersona.c Inline Hook getsockopt 修正 TUN RTT】 | ✓ `v1.261218.19` | — | — | 🟢 `[Hook-Native]` · `cwpersona.c` |
| `libc: __system_property_find` | `静态 · ELF/JNI` | Native 层 Bionic 属性句柄查找（ChatGPT v1.2026.349 libopenai_system_properties.so 调用，cwpersona.c 完整覆写） | — | — | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Native]` · `cwpersona.c`, `NativeHooks.java` |
| `libc: __system_property_get` | `静态 · ELF/JNI` | Native 层（libc）直接读取系统属性，绕过 Java Build/SystemProperties | ✓ `v1.261117.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Native]` · `cwpersona.c`, `NativeHooks.java` |
| `libc: __system_property_read` | `静态 · ELF/JNI` | Native 层 Bionic 属性读取（ChatGPT v1.2026.349 libopenai_system_properties.so 调用，cwpersona.c + SystemPropertiesHooks 双层覆写） | — | — | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Java+Native]` · `cwpersona.c`, `SystemPropertiesHooks.java` |
| `libc: __system_property_read_callback` | `静态 · ELF/JNI` | Native 层 Bionic 属性回调读取（ChatGPT v1.2026.349 libopenai_system_properties.so 调用，cwpersona.c 完整覆写） | — | — | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Native]` · `cwpersona.c`, `NativeHooks.java` |
| `libc: access` | `静态 · ELF/JNI` | Native 层文件访问权限检查（实测仅 libsqliteJni.so 数据库文件 VFS 使用） | ✓ `v1.261117.19` | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `libc: dl_iterate_phdr` | `静态 · ELF/JNI` | Native 动态链接器遍历已加载 .so 列表（已由 cwpersona.c Hook 过滤掉本模块/LSPosed/Zygisk 条目，不影响正常 C++ 异常展开） | ✓ `v1.261117.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Native]` · `cwpersona.c`, `NativeHooks.java` |
| `libc: fopen` | `静态 · ELF/JNI` | Native C 标准库打开文件（读 /proc/* 或配置文件） | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Native]` · `cwpersona.c`, `NativeHooks.java` |
| `libc: fstatat` | `静态 · ELF/JNI` | Native 层相对路径文件状态查询（ChatGPT 原生库本地存储 VFS） | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Native]` · `cwpersona.c` |
| `libc: getsockopt` | `静态 · ELF/JNI` | librust_services.so（RustSystem.socket）调用 getsockopt(TCP_INFO) 探本地 TUN Fake-IP 延迟【T1 可攻克：cwpersona.c hook_func Inline Hook】 | ✓ `v1.261218.19` | ✓ `v1.261218.17` | 🆕 **`v1.2026.349`** | 🟢 `[Hook-Native]` · `cwpersona.c` |
| `libc: lstat` | `静态 · ELF/JNI` | Native 层符号链接状态查询（实测归属 libsentry.so / libsqliteJni.so） | ✓ `v1.261117.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `libc: open` | `静态 · ELF/JNI` | Native 层打开文件（常被用于读 /proc/self/maps 扫注入库或探测 su） | ✓ `v1.261117.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Native]` · `cwpersona.c`, `NativeHooks.java` |
| `libc: openat` | `静态 · ELF/JNI` | Native 层相对路径打开文件（现代 libc open 的实际入口） | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Native]` · `cwpersona.c`, `NativeHooks.java` |
| `libc: ptrace` | `静态 · ELF/JNI` | Native 进程追踪系统调用（实测归属 libsentry.so 崩溃转储抓栈用） | ✓ `v1.261117.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `libc: stat` | `静态 · ELF/JNI` | Native 层文件状态查询（实测归属 libsentry.so / libsqliteJni.so 本地存储） | ✓ `v1.261117.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `libc: syscall` | `静态 · ELF/JNI` | Native libc syscall() 导入（已核验为各库常规 gettid/futex/getrandom，非反检测；无需 Hook） | ✓ `v1.261117.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `libc: uname` | `静态 · ELF/JNI` | Native 读取内核版本（实测归属 libsentry.so 崩溃环境上下文） | ✓ `v1.261117.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Native]` · `cwpersona.c`, `NativeHooks.java` |
| `path: /proc/cpuinfo` | `静态 · DEX+ELF` | 读取 CPU 信息（实测 libopus_jni.so 用于 ARM NEON 音频指令集检测） | ✓ `v1.261117.19` | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `path: /proc/self/maps` | `静态 · DEX+ELF` | 进程内存映射表（已由 cwpersona.c 原生过滤 cwpersona/claudewilson/lsplant/zygisk，0 痕迹） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Native]` · `cwpersona.c`, `NativeHooks.java` |
| `path: /proc/self/stat` | `静态 · DEX+ELF` | 进程运行状态文件（已由 cwpersona.c 原生拦截过滤，0 痕迹） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Native]` · `cwpersona.c`, `NativeHooks.java` |
| `path: /proc/self/statm` | `静态 · DEX` | 进程内存页统计文件（ANR/内存采样器读取，不含注入或 Root 痕迹） | ✓ `v1.261127.19` | ✓ `v1.261218.17` | — | ⚪ `[已归档噪音]` |
| `path: /proc/self/status` | `静态 · DEX` | 进程状态与 TracerPid 文件（已由 cwpersona.c 原生拦截过滤，0 痕迹） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Native]` · `cwpersona.c`, `NativeHooks.java` |
| `path: /proc/version` | `静态 · DEX` | Linux 内核版本只读信息，本身不含任何注入或模块痕迹 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `path: /sbin/su` | `静态 · DEX` | Root 二进制路径（已由 RootArtifactHooks Java/Os 全接口隐藏，且两款新版 .so 均未引用，0 痕迹） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `RootArtifactHooks.java`, `RootArtifactPolicy.java` |
| `path: /su/bin/su` | `静态 · DEX` | Root 二进制路径（已由 RootArtifactHooks Java/Os 全接口隐藏，且两款新版 .so 均未引用，0 痕迹） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `RootArtifactHooks.java`, `RootArtifactPolicy.java` |
| `path: /sys/devices/system/cpu` | `静态 · DEX` | CPU 核数拓扑只读信息，本身不含任何注入或模块痕迹 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `path: /sys/devices/system/cpu/cpu` | `静态 · DEX` | Hooked in cwpersona.c (cw_open/cw_openat/cw_fopen) via memfd_create: aligns cpuinfo_max_freq/scaling_max_freq to spoofed flagship SoC cluster table (v1.0.32) | ✓ `v1.261127.19` | — | — | 🟢 `[Hook-Native]` · `cwpersona.c`, `NativeHooks.java`, `PersonaSynth.java` |
| `path: /sys/devices/system/cpu/possible` | `静态 · ELF` | CPU 最大核数只读信息，本身不含任何注入或模块痕迹 | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `path: /sys/devices/system/cpu/present` | `静态 · ELF` | CPU 当前核数只读信息，本身不含任何注入或模块痕迹 | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `path: /system/bin/su` | `静态 · DEX` | Root 二进制路径（已由 RootArtifactHooks Java/Os 全接口隐藏，且两款新版 .so 均未引用，0 痕迹） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `RootArtifactHooks.java`, `RootArtifactPolicy.java` |
| `path: /system/xbin/su` | `静态 · DEX` | Root 二进制路径（已由 RootArtifactHooks Java/Os 全接口隐藏，且两款新版 .so 均未引用，0 痕迹） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `RootArtifactHooks.java`, `RootArtifactPolicy.java` |

## 8. 内置遥测 SDK 与本地持久化存储（SDKs & Local Stores）

| 采集项 / 信号 | 采集源（静/动） | 使用场景 / 备注 | claude (`v1.261224.19`) | duet (`v1.261223.17`) | chatgpt (`v1.2026.349`) | ClaudeWilson 动作 |
|---|---|---|---|---|---|---|
| `SDK: bitdrift` | `静态 · Store/SDK` | Bitdrift 移动端可观测性 SDK（ChatGPT 内置实时遥测引擎） | — | — | ✓ `v1.2026.300` | 🔵 `[仅诊断/可重置]` · `ChatGptRiskCollector.java`, `ChatGptChecklist.java` |
| `SDK: datadog` | `静态 · Store/SDK` | Datadog RUM 真实用户监控 SDK（持久化 anonymous_id 与网络事件） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🔵 `[仅诊断/可重置]` · `ClaudeRiskCollector.java`, `ChatGptRiskCollector.java`, `DataClean.java` |
| `SDK: datatransport` | `静态 · Store/SDK` | Google Datatransport / Firelog 事件上报队列（采集地区/MCC/语言/时区/指纹） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java+Native]` · `BuildHooks.java`, `TelephonyHooks.java`, `TelemetryStore.java` |
| `SDK: firebase` | `静态 · Store/SDK` | Firebase 套件（FID 安装标识、崩溃、远程配置、推送） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🔵 `[仅诊断/可重置]` · `ClaudeRiskCollector.java`, `ChatGptRiskCollector.java`, `DataClean.java` |
| `SDK: gms_location` | `静态 · Store/SDK` | Google Play Services 融合定位 SDK（高精度/粗定位回调） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `LocationHooks.java` |
| `SDK: play_billing` | `静态 · Store/SDK` | Google Play 结算 SDK（关联 Google 账号付款国家与订阅状态） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🔵 `[仅诊断/可重置]` · `BillingRegion.java` |
| `SDK: play_integrity` | `静态 · Store/SDK` | Google Play Integrity 服务端完整性核验 SDK（硬件/系统/应用真伪） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟣 `[T2系统联动]` · `TrickyStoreSync.java`, `Attest.java`, `IntegrityVerdictProbe.java` |
| `SDK: segment` | `静态 · Store/SDK` | Segment 行为分析与归因 SDK（维护 anonymousId / userId / Widevine device.id） | — | — | ✓ `v1.2026.300` | 🔵 `[仅诊断/可重置]` · `ChatGptRiskCollector.java`, `DataClean.java` |
| `SDK: sentry` | `静态 · Store/SDK` | Sentry 崩溃与性能遥测 SDK（持久化 installation_id 与设备标签） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🔵 `[仅诊断/可重置]` · `ClaudeRiskCollector.java`, `ChatGptRiskCollector.java`, `DataClean.java` |
| `SDK: statsig` | `静态 · Store/SDK` | Statsig 实验与功能开关 SDK（ChatGPT 用于账号年龄、订阅、locale 分流） | — | — | ✓ `v1.2026.300` | 🔵 `[仅诊断/可重置]` · `ChatGptRiskCollector.java`, `DataClean.java` |
| `Store: GlanceAppWidgetManager.preferences_pb` | `静态 · Store/SDK` | AndroidX Glance 桌面小组件状态存储（非风控） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `Store: PersistedInstallation.` | `静态 · Store/SDK` | Firebase 安装 ID（FID）持久化文件（重装或清数据后重置） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🔵 `[仅诊断/可重置]` · `DataClean.java`, `TargetIdentityReset.java` |
| `Store: __Host-ant_trusted_device` | `静态 · Store/SDK` | 绑定至 claude.ai 的可信设备 Cookie（d78/jq、g00/t 与 5 个 StrongBox KeyStore 别名及 GMS Block Store sync_3 联动，封号重生清洗必清项） | ✓ `v1.261218.19` | ✓ `v1.261218.17` | — | 🟢 `[Hook-Java]` · `DataClean.java`, `TargetIdentityReset.java`, `IdentityHooks.java` |
| `Store: _aibo.preferences_pb` | `静态 · Store/SDK` | Claude Duet (com.anthropic.aibo) 独有 Jetpack DataStore 持久化文件（封号重生清洗 DataClean/pm clear 必清项） | — | ✓ `v1.261218.17` | — | 🔵 `[仅诊断/可重置]` · `DataClean.java`, `TargetIdentityReset.java`, `ClaudeRiskCollector.java` |
| `Store: com.google.android.datatransport.events` | `静态 · Store/SDK` | Firelog 待上传事件 SQLite 队列（含 country/locale/mcc_mnc/tz/fingerprint 元数据） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🔵 `[仅诊断/可重置]` · `ClaudeRiskCollector.java`, `ChatGptRiskCollector.java`, `DataClean.java` |
| `Store: datastore/core` | `静态 · Store/SDK` | Jetpack DataStore 基础存储框架路径 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `Store: datastore/preferences` | `静态 · Store/SDK` | Jetpack DataStore 键值偏好存储路径 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `Store: device_id_prefs` | `静态 · Store/SDK` | Claude 本地自建设备 ID 存储（SharedPreferences） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | — | 🔵 `[仅诊断/可重置]` · `ClaudeRiskCollector.java`, `DataClean.java` |
| `Store: global_cookie_storage` | `静态 · Store/SDK` | ChatGPT 全局网络 Cookie 存储（_cfuvid / oai_sc / Play Integrity 前缀） | — | — | ✓ `v1.2026.300` | 🔵 `[仅诊断/可重置]` · `ChatGptRiskCollector.java`, `DataClean.java` |
| `Store: global_cookie_storage.` | `静态 · Store/SDK` | ChatGPT 全局 Cookie 持久化分片文件 | — | — | ✓ `v1.2026.300` | 🔵 `[仅诊断/可重置]` · `ChatGptRiskCollector.java`, `DataClean.java` |
| `Store: shared_prefs/app_prefs.xml` | `静态 · Store/SDK` | Claude 应用偏好与本地账号句柄/订阅等级缓存 | ✓ `v1.261113.19` | — | — | 🔵 `[仅诊断/可重置]` · `ClaudeRiskCollector.java`, `DataClean.java` |
| `Store: shared_prefs/debug_secret_prefs_enc.xml` | `静态 · Store/SDK` | Claude / Duet 内部研发调试加密偏好文件（EncryptedSharedPreferences b91.c，正式版无身份写入，且数据清理已全量清除 shared_prefs） | 🆕 **`v1.261224.19`** | 🆕 **`v1.261223.17`** | — | ⚪ `[已归档噪音]` · `DataClean.java` |
| `Store: shared_prefs/device_id_prefs.xml` | `静态 · Store/SDK` | Claude 本地设备 ID XML 持久化文件 | ✓ `v1.261113.19` | — | — | 🔵 `[仅诊断/可重置]` · `ClaudeRiskCollector.java`, `DataClean.java` |
| `Store: shared_prefs/webview_profiles.xml` | `静态 · Store/SDK` | Claude 多账号隔离 WebView Profile 映射文件（IsolatedWebViewProfile，存账号 WebView profile ID，数据清理 pm clear 已完整清除） | ✓ `v1.261120.19` | ✓ `v1.261218.17` | — | 🔵 `[仅诊断/可重置]` · `DataClean.java` |
| `Store: sift_queue` | `静态 · Store/SDK` | Sift 反欺诈风险指纹本地持久化队列（DataStore protobuf） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | — | 🔵 `[仅诊断/可重置]` · `DataClean.java`, `TargetIdentityReset.java` |
| `Store: statsig_event_queue_` | `静态 · Store/SDK` | ChatGPT Statsig 本地事件队列（含 stable_id / locale） | — | — | ✓ `v1.2026.300` | 🔵 `[仅诊断/可重置]` · `ChatGptRiskCollector.java`, `DataClean.java` |
| `Store: trusted_device_` | `静态 · Store/SDK` | Claude 受信任设备凭证缓存 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | — | 🔵 `[仅诊断/可重置]` · `DataClean.java`, `TargetIdentityReset.java` |
| `Store: user_cookies_` | `静态 · Store/SDK` | Claude 会话与 Cloudflare 风控 Cookie（_cfuvid / sessionKeyV3） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | — | 🔵 `[仅诊断/可重置]` · `ClaudeRiskCollector.java`, `DataClean.java` |

## 9. 权限与 `<queries>` 包查询声明（Permissions & Queries）

| 采集项 / 信号 | 采集源（静/动） | 使用场景 / 备注 | claude (`v1.261224.19`) | duet (`v1.261223.17`) | chatgpt (`v1.2026.349`) | ClaudeWilson 动作 |
|---|---|---|---|---|---|---|
| `ACCESS_COARSE_LOCATION` | `静态 · Manifest` | 粗略网络定位权限（敏感位置信号，配合 LocationHooks 伪装） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `LocationHooks.java`, `TargetPermissionCollector.java` |
| `ACCESS_FINE_LOCATION` | `静态 · Manifest` | 精确 GPS 定位权限（敏感位置信号，配合 LocationHooks 伪装） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `LocationHooks.java`, `TargetPermissionCollector.java` |
| `ACCESS_NETWORK_STATE` | `静态 · Manifest` | 查询网络连接状态与 VPN/代理能力（配合 NetworkHooks） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` · `NetworkHooks.java` |
| `ACCESS_WIFI_STATE` | `静态 · Manifest` | 读取当前 Wi-Fi 连接状态与名称（配合 WifiHooks 伪装） | ✓ `v1.261211.19` | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `WifiHooks.java` |
| `BLUETOOTH` | `静态 · Manifest` | 旧版蓝牙访问权限（蓝牙音频与设备枚举） | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BleHooks.java` |
| `BLUETOOTH_CONNECT` | `静态 · Manifest` | Android 12+ 蓝牙连接与已配对设备查询权限（配合 BleHooks） | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `BleHooks.java` |
| `CALL_PHONE` | `静态 · Manifest` | ChatGPT Dots 主动助手拨打电话业务权限（非风控指纹） | — | — | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `CAMERA` | `静态 · Manifest` | 摄像头拍照/视频对话权限 | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `CHANGE_NETWORK_STATE` | `静态 · Manifest` | 语音通话多路径切网（Wi-Fi/蜂窝切换）权限 | ✓ `v1.261113.19` | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `CREDENTIAL_MANAGER_QUERY_CANDIDATE_CREDENTIALS` | `静态 · Manifest` | Android 14+ Credential Manager 登录凭证候选查询权限（非风控指纹） | — | — | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `DETECT_SCREEN_CAPTURE` | `静态 · Manifest` | Android 14+ 截屏感知权限（防敏感界面截屏提醒） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `DETECT_SCREEN_RECORDING` | `静态 · Manifest` | Android 15+ 录屏感知权限（配套截屏感知，非风控指纹） | ✓ `v1.261207.19` | ✓ `v1.261218.17` | — | ⚪ `[已归档噪音]` |
| `EXECUTE_APP_FUNCTIONS` | `静态 · Manifest` | Android 16+ AppFunctions 跨应用动作执行权限（ChatGPT Dots 主动 Agent 能力） | — | — | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `FOREGROUND_SERVICE` | `静态 · Manifest` | 前台服务保活权限（语音/上传任务） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `FOREGROUND_SERVICE_DATA_SYNC` | `静态 · Manifest` | 前台数据同步服务权限 | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `FOREGROUND_SERVICE_MEDIA_PLAYBACK` | `静态 · Manifest` | 前台语音播报服务权限 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `FOREGROUND_SERVICE_MEDIA_PROJECTION` | `静态 · Manifest` | 前台屏幕共享服务权限（ChatGPT 视频/屏幕对话） | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `FOREGROUND_SERVICE_MICROPHONE` | `静态 · Manifest` | 前台麦克风语音服务权限 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `FOREGROUND_SERVICE_PHONE_CALL` | `静态 · Manifest` | 前台通话管理服务权限 | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `HIDE_OVERLAY_WINDOWS` | `静态 · Manifest` | Android 12+ 防悬浮窗劫持点击保护权限 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | — | ⚪ `[已归档噪音]` |
| `INTERNET` | `静态 · Manifest` | 访问互联网（应用基础网络权限） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` · `TargetPermissionCollector.java` |
| `MANAGE_ASSISTANT_AUDIO` | `静态 · Manifest` | 语音助手音频焦点管理权限（ChatGPT 语音/Dots 业务） | — | — | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `MANAGE_OWN_CALLS` | `静态 · Manifest` | Telecom 框架托管语音通话音频焦点权限 | ✓ `v1.261211.19` | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `MODIFY_AUDIO_SETTINGS` | `静态 · Manifest` | 语音通话音频路由与音量控制权限 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `NFC` | `静态 · Manifest` | NFC 近场通信能力（ChatGPT 硬件密钥/NFC 场景） | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `POST_NOTIFICATIONS` | `静态 · Manifest` | Android 13+ 系统通知展示权限 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `POST_PROMOTED_NOTIFICATIONS` | `静态 · Manifest` | Android 16+ 实时进度置顶通知权限 | — | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `READ_ASSIST_STRUCTURE_SCREEN_CONTENT` | `静态 · Manifest` | 设为系统默认语音助手时读取屏幕上下文权限 | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `READ_BASIC_PHONE_STATE` | `静态 · Manifest` | Android 13+ 读取基础运营商与网络类型权限（免弹窗） | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `TelephonyHooks.java` |
| `READ_CALENDAR` | `静态 · Manifest` | 日历读取集成权限 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `READ_CALL_LOG` | `静态 · Manifest` | ChatGPT Dots 主动助手读取通话记录业务权限（非风控指纹） | — | — | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `READ_CONTACTS` | `静态 · Manifest` | 通讯录读取权限（ChatGPT 联系人/调用集成） | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `READ_PHONE_STATE` | `静态 · Manifest` | 读取 SIM/运营商/通话状态权限（核心电话画像权限） | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `TelephonyHooks.java` |
| `READ_SMS` | `静态 · Manifest` | ChatGPT Dots 主动助手读取短信业务权限（非风控指纹） | — | — | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `RECEIVE_BOOT_COMPLETED` | `静态 · Manifest` | 开机后恢复定时任务/推送监听 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `RECORD_AUDIO` | `静态 · Manifest` | 麦克风录音权限（语音对话功能） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `REQUEST_PASSWORD_COMPLEXITY` | `静态 · Manifest` | Screen lock complexity capability check in Lh32 integrity VM; non-persona | ✓ `v1.261210.19` | — | — | ⚪ `[已归档噪音]` |
| `RUN_USER_INITIATED_JOBS` | `静态 · Manifest` | Android 14+ 用户主动发起长时后台传输任务权限（如 PDF/附件下载，非风控指纹） | ✓ `v1.261211.19` | 🆕 **`v1.261223.17`** | — | ⚪ `[已归档噪音]` |
| `SEND_SMS` | `静态 · Manifest` | 短信发送集成权限（ChatGPT 助手动作） | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `USE_BIOMETRIC` | `静态 · Manifest` | 生物识别（指纹/面容）解锁权限 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `USE_FINGERPRINT` | `静态 · Manifest` | 旧版指纹解锁权限 | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `USE_FULL_SCREEN_INTENT` | `静态 · Manifest` | 锁屏语音来电/闹钟全屏提醒权限 | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `USE_PINNED_WINDOWING_LAYER` | `静态 · Manifest` | Android 17 (targetSdk=37) pinned windowing layer UI permission; non-persona capability | ✓ `v1.261207.19` | — | — | ⚪ `[已归档噪音]` |
| `VIBRATE` | `静态 · Manifest` | 触觉反馈振动权限 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `WAKE_LOCK` | `静态 · Manifest` | 语音与后台传输防休眠唤醒锁 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `WRITE_CALENDAR` | `静态 · Manifest` | 日历写入集成权限 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `WRITE_EXTERNAL_STORAGE` | `静态 · Manifest` | 旧版外部存储导出文件权限 | ✓ `v1.261113.19` | — | — | ⚪ `[已归档噪音]` |
| `com.android.alarm.permission.SET_ALARM` | `静态 · Manifest` | 语音助手设置系统闹钟权限 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `com.android.vending.BILLING` | `静态 · Manifest` | Google Play 应用内订阅结算权限 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `com.anthropic.aibo.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` | `静态 · Manifest` | AndroidX 内部动态广播隔离签名权限（Claude Duet，非采集） | — | ✓ `v1.261218.17` | — | ⚪ `[已归档噪音]` |
| `com.anthropic.claude.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` | `静态 · Manifest` | AndroidX 内部动态广播隔离签名权限（非采集） | ✓ `v1.261113.19` | — | — | ⚪ `[已归档噪音]` |
| `com.google.android.c2dm.permission.RECEIVE` | `静态 · Manifest` | FCM 云推送接收权限 | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `com.google.android.finsky.permission.BIND_GET_INSTALL_REFERRER_SERVICE` | `静态 · Manifest` | 查询 Google Play 安装归因服务权限（现已由 IdentityHooks 覆写为 Play 商店自然归因） | ✓ `v1.261113.19` | ✓ `v1.261218.17` | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `IdentityHooks.java` |
| `com.google.android.gms.permission.AD_ID` | `静态 · Manifest` | 读取 Google 广告标识符权限（ChatGPT 已调用 AdvertisingIdClient，现已由 IdentityHooks 按人设派生虚拟 UUID 覆写） | — | — | ✓ `v1.2026.300` | 🟢 `[Hook-Java]` · `IdentityHooks.java`, `PersonaSynth.java` |
| `com.openai.chatgpt.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` | `静态 · Manifest` | AndroidX 内部动态广播隔离签名权限（非采集） | — | — | ✓ `v1.2026.300` | ⚪ `[已归档噪音]` |
| `query: com.android.providers.downloads` | `静态 · Manifest` | Android 系统下载文档提供器（SAF 文件/PDF 附件选择器读取，非设备指纹或风控采集） | ✓ `v1.261113.19` | 🆕 **`v1.261223.17`** | — | ⚪ `[已归档噪音]` |
| `query: com.google.android.gms.tflite_dynamite` | `静态 · Manifest` | GMS TensorFlow Lite 动态模块查询（本地端侧推理组件） | — | — | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `query: com.samsung.android.app.notes` | `静态 · Manifest` | ChatGPT Dots 三星笔记连接器可见性查询 | — | — | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `query: com.samsung.android.app.reminder` | `静态 · Manifest` | ChatGPT Dots 三星提醒连接器可见性查询 | — | — | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `query: com.samsung.android.calendar` | `静态 · Manifest` | ChatGPT Dots 三星日历连接器可见性查询 | — | — | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `query: com.sec.android.app.clockpackage` | `静态 · Manifest` | ChatGPT Dots 三星时钟连接器可见性查询 | — | — | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `query: com.sec.android.gallery3d` | `静态 · Manifest` | ChatGPT Dots 三星相册连接器可见性查询 | — | — | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `query: com.tencent.mm` | `静态 · Manifest` | ChatGPT 分享/消息连接器包可见性声明（微信，应用列表隐身策略可按需隐藏） | — | — | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `query: com.viber.voip` | `静态 · Manifest` | ChatGPT 分享/消息连接器包可见性声明（Viber） | — | — | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `query: com.zing.zalo` | `静态 · Manifest` | ChatGPT 分享/消息连接器包可见性声明（Zalo） | — | — | 🆕 **`v1.2026.349`** | ⚪ `[已归档噪音]` |
| `android.permission.health.*` *(折叠)* | `静态 · Manifest` | Health Connect 健康数据集成权限（步数/心率/睡眠等），非设备风控指纹 | ✓ (41 项) | — | ✓ (43 项) | ⚪ `[业务权限，无需伪装]` |
| `<queries>` 系统/Google 组件 *(折叠)* | `静态 · Manifest` | 声明对 Play Store / GMS / Chrome / ART / Conscrypt / HealthData 等系统包可见性 | ✓ (15 项) | ✓ (15 项) | ✓ (11 项) | 🔵 `[如新增敏感包将自动单独展开]` |
| `<queries>` 第三方常用 App *(折叠)* | `静态 · Manifest` | 声明对 WhatsApp / Telegram / Line / Kakao / 1Password / Spotify / Uber 等分享或调起目标可见性 | ✓ (1 项) | ✓ (3 项) | ✓ (28 项) | 🔵 `[业务分享/调起，新增将单独展开]` |

## 10. 历史基线审计台账（Version Ledger）

| 目标 | versionName | versionCode | min/target/compile SDK | 信号总数 | 采样时间 |
|---|---|---|---|---|---|
| `claude` | `1.261113.19` | `26111319` | `32/37/37` | 192 | 2026-11-19T14:59:17+11:00 |
| `claude` | `1.261117.19` | `26111719` | `32/37/37` | 215 | 2026-11-19T15:23:24+11:00 |
| `claude` | `1.261120.19` | `26112019` | `32/37/37` | 216 | 2026-11-22T13:09:44+11:00 |
| `claude` | `1.261127.19` | `26112719` | `32/37/37` | 220 | 2026-11-29T23:30:24+11:00 |
| `claude` | `1.261207.19` | `26120719` | `32/37/37` | 226 | 2026-12-10T22:15:44+11:00 |
| `claude` | `1.261210.19` | `26121019` | `32/37/37` | 275 | 2026-12-12T16:14:08+11:00 |
| `claude` | `1.261211.19` | `26121119` | `32/37/37` | 306 | 2026-12-13T22:11:50+11:00 |
| `claude` | `1.261218.19` | `26121819` | `32/37/37` | 265 | 2026-12-22T00:21:07-05:00 |
| `claude` | `1.261224.19` | `26122419` | `32/37/37` | 265 | 2026-12-26T16:57:13+09:00 |
| `duet` | `1.261218.17` | `26121817` | `32/37/37` | 175 | 2026-12-22T21:46:09-05:00 |
| `duet` | `1.261223.17` | `26122317` | `32/37/37` | 180 | 2026-12-26T16:57:19+09:00 |
| `chatgpt` | `1.2026.300` | `2630015` | `32/37/37` | 284 | 2026-11-19T15:21:49+11:00 |
| `chatgpt` | `1.2026.349` | `2634921` | `32/37/37` | 323 | 2026-12-22T21:46:12-05:00 |
