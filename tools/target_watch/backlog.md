# Hook 增量工作队列（Target Watch Backlog）

最后更新：2026-12-26T16:57:19+09:00  |  总计：125 项

状态流转：`DISCOVERED` → `TRIAGED` → `APPROVED` → `IN_PROGRESS` → `VERIFIED` → `CLOSED`（或 `WONTFIX_*`）

## 待处理队列

_当前无待处理 Hook 增量项。_

## 已闭环 / 已忽略

| ID | 目标 | 状态 | 信号 | 更新时间 |
|---|---|---|---|---|
| `HW-20261213-012` | `claude` | `CLOSED` | `api:Landroid/net/wifi/WifiManager;->isWifiStandardSupported` | 2026-12-22T21:46:19-05:00 |
| `HW-20261213-013` | `claude` | `CLOSED` | `api:Landroid/net/wifi/WifiManager;->isWpa3SaeSupported` | 2026-12-22T21:46:19-05:00 |
| `HW-20261213-014` | `claude` | `CLOSED` | `api:Landroid/net/wifi/WifiManager;->isWpa3SuiteBSupported` | 2026-12-22T21:46:19-05:00 |
| `HW-20261213-015` | `claude` | `WONTFIX_NOISE` | `perm:android.permission.RUN_USER_INITIATED_JOBS` | 2026-12-22T21:46:19-05:00 |
| `HW-20261221-001` | `claude` | `WONTFIX_NOISE` | `api:Landroid/hardware/SensorManager;->getAngleChange` | 2026-12-22T21:46:19-05:00 |
| `HW-20261221-002` | `claude` | `WONTFIX_NOISE` | `api:Landroid/hardware/SensorManager;->getRotationMatrixFromVector` | 2026-12-22T21:46:19-05:00 |
| `HW-20261221-003` | `claude` | `CLOSED` | `api:Landroid/telephony/TelephonyManager;->getManufacturerCode` | 2026-12-22T21:46:19-05:00 |
| `HW-20261222-001` | `claude` | `CLOSED` | `api:Landroid/net/Network;->bindSocket` | 2026-12-22T21:46:19-05:00 |
| `HW-20261222-002` | `claude` | `CLOSED` | `api:Landroid/net/Network;->openConnection` | 2026-12-22T21:46:19-05:00 |
| `HW-20261222-003` | `claude` | `CLOSED` | `api:Landroid/os/ParcelFileDescriptor;->fromSocket` | 2026-12-22T21:46:19-05:00 |
| `HW-20261222-004` | `claude` | `CLOSED` | `api:Landroid/os/ParcelFileDescriptor;->getFd` | 2026-12-22T21:46:19-05:00 |
| `HW-20261222-005` | `claude` | `CLOSED` | `api:Landroid/se/omapi/Reader;->getName` | 2026-12-22T21:46:19-05:00 |
| `HW-20261222-006` | `claude` | `CLOSED` | `api:Landroid/se/omapi/SEService;->getReaders` | 2026-12-22T21:46:19-05:00 |
| `HW-20261222-007` | `claude` | `CLOSED` | `api:Lcom/anthropic/claude/rust/RustSystem;->adapter` | 2026-12-22T21:46:19-05:00 |
| `HW-20261222-008` | `claude` | `CLOSED` | `api:Lcom/anthropic/claude/rust/RustSystem;->socket` | 2026-12-22T21:46:19-05:00 |
| `HW-20261222-009` | `claude` | `CLOSED` | `api:Ljava/net/DatagramSocket;->connect` | 2026-12-22T21:46:19-05:00 |
| `HW-20261222-010` | `claude` | `CLOSED` | `api:Ljava/net/DatagramSocket;->receive` | 2026-12-22T21:46:19-05:00 |
| `HW-20261222-011` | `claude` | `CLOSED` | `api:Ljava/net/DatagramSocket;->send` | 2026-12-22T21:46:19-05:00 |
| `HW-20261222-012` | `claude` | `CLOSED` | `api:Ljava/net/ProxySelector;->getDefault` | 2026-12-22T21:46:19-05:00 |
| `HW-20261222-013` | `claude` | `CLOSED` | `api:Ljava/net/ProxySelector;->select` | 2026-12-22T21:46:19-05:00 |
| `HW-20261222-014` | `claude` | `CLOSED` | `native:getsockopt` | 2026-12-22T21:46:19-05:00 |
| `HW-20261222-015` | `claude` | `CLOSED` | `store:__Host-ant_trusted_device` | 2026-12-22T21:46:19-05:00 |
| `HW-20261222-016` | `chatgpt` | `WONTFIX_NOISE` | `api:Landroid/net/LinkProperties;->getDomains` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-017` | `chatgpt` | `WONTFIX_NOISE` | `api:Landroid/security/keystore/KeyGenParameterSpec$Builder;->setAttestationChallenge` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-018` | `chatgpt` | `WONTFIX_NOISE` | `api:Landroid/security/keystore/KeyGenParameterSpec$Builder;->setIsStrongBoxBacked` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-019` | `chatgpt` | `WONTFIX_NOISE` | `api:Landroid/security/keystore/KeyInfo;->getSecurityLevel` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-020` | `chatgpt` | `WONTFIX_NOISE` | `api:Landroid/security/keystore/KeyInfo;->isInsideSecureHardware` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-021` | `chatgpt` | `WONTFIX_NOISE` | `native:__system_property_read` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-022` | `chatgpt` | `WONTFIX_NOISE` | `perm:android.permission.CALL_PHONE` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-023` | `chatgpt` | `WONTFIX_NOISE` | `perm:android.permission.CREDENTIAL_MANAGER_QUERY_CANDIDATE_CREDENTIALS` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-024` | `chatgpt` | `WONTFIX_NOISE` | `perm:android.permission.EXECUTE_APP_FUNCTIONS` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-025` | `chatgpt` | `WONTFIX_NOISE` | `perm:android.permission.MANAGE_ASSISTANT_AUDIO` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-026` | `chatgpt` | `WONTFIX_NOISE` | `perm:android.permission.READ_CALL_LOG` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-027` | `chatgpt` | `WONTFIX_NOISE` | `perm:android.permission.READ_SMS` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-028` | `chatgpt` | `WONTFIX_NOISE` | `prop:ro.boot.flash.locked` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-029` | `chatgpt` | `WONTFIX_NOISE` | `prop:ro.boot.vbmeta.device_state` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-030` | `chatgpt` | `WONTFIX_NOISE` | `prop:ro.boot.verifiedbootstate` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-031` | `chatgpt` | `WONTFIX_NOISE` | `prop:ro.build.version.codename` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-032` | `chatgpt` | `WONTFIX_NOISE` | `query:com.google.android.gms.tflite_dynamite` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-033` | `chatgpt` | `WONTFIX_NOISE` | `query:com.samsung.android.app.notes` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-034` | `chatgpt` | `WONTFIX_NOISE` | `query:com.samsung.android.app.reminder` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-035` | `chatgpt` | `WONTFIX_NOISE` | `query:com.samsung.android.calendar` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-036` | `chatgpt` | `WONTFIX_NOISE` | `query:com.sec.android.app.clockpackage` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-037` | `chatgpt` | `WONTFIX_NOISE` | `query:com.sec.android.gallery3d` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-038` | `chatgpt` | `WONTFIX_NOISE` | `query:com.tencent.mm` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-039` | `chatgpt` | `WONTFIX_NOISE` | `query:com.viber.voip` | 2026-12-22T21:46:44-05:00 |
| `HW-20261222-040` | `chatgpt` | `WONTFIX_NOISE` | `query:com.zing.zalo` | 2026-12-22T21:46:44-05:00 |
| `HW-20261226-001` | `claude` | `WONTFIX_NOISE` | `store:shared_prefs/debug_secret_prefs_enc.xml` | 2026-12-26T08:00:00Z |
| `HW-20261226-002` | `duet` | `WONTFIX_NOISE` | `query:com.android.providers.downloads` | 2026-12-26T08:00:00Z |
| `HW-20261226-003` | `duet` | `WONTFIX_NOISE` | `store:shared_prefs/debug_secret_prefs_enc.xml` | 2026-12-26T08:00:00Z |
