package com.walter.claudewilson;

import android.app.Dialog;
import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.animation.DecelerateInterpolator;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.walter.claudewilson.model.KeyboxValidator;

/**
 * Compact, plain-language offline BottomSheet for Keystore2 attestation status, hardware-probed
 * RKP self-issuance capability, gated local {@code keybox.xml} import, and collapsible guide.
 */
final class KeyboxSheets {
    private static final int BG = UiSection.BG;
    private static final int CARD = UiSection.CARD;
    private static final int CARD2 = UiSection.CARD2;
    private static final int STROKE = UiSection.STROKE;
    private static final int STROKE2 = 0xFF2B454B;
    private static final int FG = UiSection.FG;
    private static final int DIM = UiSection.DIM;
    private static final int MUTE = UiSection.MUTE;
    private static final int CYAN = UiSection.CYAN;
    private static final int GREEN = UiSection.GREEN;
    private static final int AMBER = UiSection.AMBER;
    private static final int RED = UiSection.RED;

    private KeyboxSheets() {}

    static boolean hasModule(String rawValue) {
        if (rawValue == null || rawValue.trim().isEmpty()) return false;
        String mod = KeyboxValidator.extractField(rawValue, "module");
        return !mod.isEmpty() && !"none".equalsIgnoreCase(mod);
    }

    static String moduleDisplayName(String rawMod) {
        if (rawMod == null || rawMod.isEmpty() || "none".equalsIgnoreCase(rawMod)) {
            return Lang.t("未安装模块", "No module");
        }
        String low = rawMod.toLowerCase(java.util.Locale.ROOT);
        if (low.contains("teesim")) return "TEESimulator";
        if (low.contains("tricky")) return "TrickyStore";
        if (low.contains("ohmykeymint") || low.equals("omk")) return "OhMyKeymint";
        return rawMod;
    }

    static String issuerCapLabel(String rawValue) {
        String cap = KeyboxValidator.issuerCapability(rawValue);
        if (KeyboxValidator.ISSUER_QCOM_CANDIDATE.equals(cap)) {
            return Lang.t("自主签发：高通 KeyMint 候选（rkp-mini / Duck-ToolBox）",
                    "Self-issue: Qualcomm KeyMint candidate (rkp-mini / Duck-ToolBox)");
        }
        if (KeyboxValidator.ISSUER_MTK_CANDIDATE.equals(cap)) {
            return Lang.t("自主签发：联发科天玑 AIDL V1 候选（仅 Duck-ToolBox）",
                    "Self-issue: MediaTek AIDL V1 candidate (Duck-ToolBox)");
        }
        if (KeyboxValidator.ISSUER_SAMSUNG_KNOX.equals(cap)) {
            return Lang.t("自主签发：不支持（三星 Knox 架构）",
                    "Self-issue: unsupported (Samsung Knox)");
        }
        if (KeyboxValidator.ISSUER_NO_RKP_HAL.equals(cap)) {
            return Lang.t("自主签发：不支持（硬件无 RKP 服务）",
                    "Self-issue: unsupported (no RKP HAL)");
        }
        if (KeyboxValidator.ISSUER_OTHER_RKP.equals(cap)) {
            return Lang.t("自主签发：有 RKP 服务（视具体签发器适配）",
                    "Self-issue: RKP HAL present (issuer-dependent)");
        }
        return "";
    }

    static String issuerHintSentence(String rawValue) {
        String cap = KeyboxValidator.issuerCapability(rawValue);
        if (KeyboxValidator.ISSUER_QCOM_CANDIDATE.equals(cap)) {
            return Lang.t("实测具备高通 KeyMint 通道，可尝试 rkp-mini / Duck-ToolBox / TeeForge-CD 自动签发（需实测 TA 是否放行），或手动导入外部 keybox.xml。",
                    "Qualcomm KeyMint detected: try rkp-mini / Duck-ToolBox / TeeForge-CD, or import keybox.xml manually.");
        }
        if (KeyboxValidator.ISSUER_MTK_CANDIDATE.equals(cap)) {
            return Lang.t("实测为联发科/天玑 RKP 平台，不支持仅高通的 rkp-mini，可尝试 Duck-ToolBox 的 MediaTek AIDL V1 通道，或手动导入外部有效 keybox.xml。",
                    "MediaTek RKP detected: rkp-mini is Qualcomm-only; try Duck-ToolBox MediaTek AIDL V1 or import keybox.xml manually.");
        }
        if (KeyboxValidator.ISSUER_SAMSUNG_KNOX.equals(cap)) {
            return Lang.t("实测本机为三星 Knox 架构，现有开源签发器不支持自主签发；如需重签请手动导入外部有效硬件 keybox.xml。",
                    "Hardware probe: Samsung Knox is unsupported by open-source issuers; import an external valid keybox.xml manually.");
        }
        if (KeyboxValidator.ISSUER_NO_RKP_HAL.equals(cap)) {
            return Lang.t("实测本机硬件无 RKP 服务（旧版 KeyMaster），不支持自主签发；请手动导入外部有效硬件 keybox.xml 或由其他签发机同步。",
                    "Hardware probe: no RKP HAL on this chipset; import an external valid keybox.xml manually.");
        }
        if (KeyboxValidator.ISSUER_OTHER_RKP.equals(cap)) {
            return Lang.t("实测存在 RKP 服务但非高通/联发科常见通道，请确认所用签发器是否支持本芯片，或手动导入外部有效 keybox.xml。",
                    "RKP HAL found on non-QCOM/MTK platform; check issuer support or import keybox.xml manually.");
        }
        return Lang.t("请手动导入外部有效硬件/RKP keybox.xml。",
                "Import a valid hardware/RKP keybox.xml locally.");
    }

    static String certDisplayText(String rawValue) {
        String kb = KeyboxValidator.extractField(rawValue, "keybox");
        String kbState = KeyboxValidator.extractField(rawValue, "kb_state");
        if ("absent".equalsIgnoreCase(kb) || "missing".equalsIgnoreCase(kb)) {
            return Lang.t("证书：未配置", "Cert: missing");
        }
        if (kbState.startsWith("aosp-sw")) {
            return Lang.t("证书：公开测试证书", "Cert: public test cert");
        }
        if (kbState.startsWith("expired")) {
            return Lang.t("证书：已过期", "Cert: expired");
        }
        if (kbState.startsWith("valid") || kbState.startsWith("expiring")) {
            return Lang.t("证书：已导入", "Cert: imported");
        }
        return "present".equalsIgnoreCase(kb)
                ? Lang.t("证书：已存在", "Cert: present")
                : Lang.t("证书：待检测", "Cert: pending");
    }

    static String shortLabel(String rawValue, boolean spoofedModel) {
        String code = KeyboxValidator.diagnoseModuleStatus(rawValue, spoofedModel);
        String cap = KeyboxValidator.issuerCapability(rawValue);
        boolean canSelfIssue = KeyboxValidator.ISSUER_QCOM_CANDIDATE.equals(cap)
                || KeyboxValidator.ISSUER_MTK_CANDIDATE.equals(cap);
        switch (code) {
            case KeyboxValidator.DIAG_NATIVE_TEE_DIRECT:
                return Lang.t("原厂硬件 TEE 直通", "Native TEE passthrough", "純正 TEE 直通");
            case KeyboxValidator.DIAG_KEYBOX_EXPIRED:
                return canSelfIssue
                        ? Lang.t("证书已过期 · 需替换", "Cert expired · replace", "期限切れ・置換")
                        : Lang.t("证书已过期 · 手动导入", "Expired · import", "期限切れ・導入");
            case KeyboxValidator.DIAG_KEYBOX_AOSP_SW:
                return canSelfIssue
                        ? Lang.t("测试证书 · 需替换", "Test cert · replace", "テスト鍵・置換")
                        : Lang.t("测试证书 · 手动导入", "Test cert · import", "テスト鍵・導入");
            case KeyboxValidator.DIAG_MODULE_MISSING:
                return Lang.t("未装重签模块", "No attest module", "未導入");
            case KeyboxValidator.DIAG_DAEMON_STOPPED:
                return Lang.t("重签进程未运行", "Daemon stopped", "停止中");
            case KeyboxValidator.DIAG_KEYBOX_MISSING:
                return Lang.t("缺少 keybox", "Missing keybox", "鍵なし");
            case KeyboxValidator.DIAG_TIER2_MISMATCH:
                return spoofedModel
                        ? Lang.t("改机型未同步", "Model unsynced", "未同期")
                        : Lang.t("未加入重签清单", "Not in target list", "対象外");
            case KeyboxValidator.DIAG_KEYBOX_EXPIRING:
            case KeyboxValidator.DIAG_READY:
                return Lang.t("已导入", "Imported", "導入済");
            default:
                return Lang.t("待检测", "Pending", "未確認");
        }
    }

    static int statusColor(String rawValue) {
        return statusColor(rawValue, false);
    }

    static int statusColor(String rawValue, boolean spoofedModel) {
        String code = KeyboxValidator.diagnoseModuleStatus(rawValue, spoofedModel);
        if (KeyboxValidator.DIAG_KEYBOX_EXPIRED.equals(code)
                || KeyboxValidator.DIAG_KEYBOX_AOSP_SW.equals(code)) {
            return RED;
        }
        if (KeyboxValidator.DIAG_TIER2_MISMATCH.equals(code)
                || KeyboxValidator.DIAG_KEYBOX_MISSING.equals(code)
                || KeyboxValidator.DIAG_MODULE_MISSING.equals(code)
                || KeyboxValidator.DIAG_DAEMON_STOPPED.equals(code)) {
            return AMBER;
        }
        if (KeyboxValidator.DIAG_READY.equals(code)
                || KeyboxValidator.DIAG_KEYBOX_EXPIRING.equals(code)
                || KeyboxValidator.DIAG_NATIVE_TEE_DIRECT.equals(code)) {
            return GREEN;
        }
        return DIM;
    }

    static String inlineAdvice(String rawValue, boolean spoofedModel) {
        String code = KeyboxValidator.diagnoseModuleStatus(rawValue, spoofedModel);
        String exp = KeyboxValidator.extractExpiryDate(rawValue);
        String issuerHint = issuerHintSentence(rawValue);
        switch (code) {
            case KeyboxValidator.DIAG_NATIVE_TEE_DIRECT:
                boolean hasTestKb = rawValue != null && rawValue.contains("kb_state=aosp-sw");
                return Lang.t(
                        "当前未改机型、原厂硬件 TEE 完好且目标未被重签模块接管，Claude 直接走原厂硬件证明。"
                                + (hasTestKb ? "（模块目录内的公开测试证书当前未生效；仅在后续改机型时需要替换。）" : "")
                                + " " + issuerHint,
                        "Native model with intact hardware TEE; Claude uses stock hardware attestation directly.");
            case KeyboxValidator.DIAG_KEYBOX_EXPIRED:
                return Lang.t(
                        "当前生效的 keybox 证书已于 " + (exp.isEmpty() ? "此前" : exp) + " 过期。" + issuerHint,
                        "Active keybox cert expired" + (exp.isEmpty() ? "" : " on " + exp) + ". " + issuerHint);
            case KeyboxValidator.DIAG_KEYBOX_AOSP_SW:
                return Lang.t(
                        "重签模块当前正以公开测试证书（非真机硬件证书）接管目标，无法通过服务端硬件证明。" + issuerHint,
                        "Attest module is serving a public AOSP test cert to target. " + issuerHint);
            case KeyboxValidator.DIAG_MODULE_MISSING:
                return Lang.t(
                        "尚未安装底层重签模块（KernelSU / Magisk / APatch 模块），改机型时无法同步覆写硬件证明中的真实型号。",
                        "No Keystore2 KSU/Magisk module installed; hardware attestation will still report your real model.");
            case KeyboxValidator.DIAG_DAEMON_STOPPED:
                return Lang.t(
                        "检测到模块目录，但重签守护进程未运行（需在 KernelSU / Magisk 中启用并启动模块），当前硬件证明仍上报原机型号。",
                        "Attest module directory found, but daemon is not running; start/enable the module so re-signing takes effect.");
            case KeyboxValidator.DIAG_KEYBOX_MISSING:
                return Lang.t(
                        "已检测到重签模块但缺少 keybox.xml。" + issuerHint,
                        "Attest module found without keybox.xml. " + issuerHint);
            case KeyboxValidator.DIAG_TIER2_MISMATCH:
                return Lang.t(
                        spoofedModel
                                ? "已改机型但未写入重签模块配置，重新应用机型或导入有效 keybox.xml 即可同步。"
                                : "重签模块已安装，但 target.txt 尚未包含目标包（Claude / Duet）。",
                        spoofedModel
                                ? "Spoofed model not synced to attest module; re-apply model or import keybox."
                                : "Attest module installed, but target package is missing in target.txt.");
            case KeyboxValidator.DIAG_KEYBOX_EXPIRING:
            case KeyboxValidator.DIAG_READY:
                return Lang.t(
                        "重签模块与硬件证书已就绪；切换人设机型时会自动同步五字段。",
                        "Attest module and hardware cert ready; 5 fields sync on model change.");
            default:
                return Lang.t(
                        "请先在目标视角完成一次扫描以读取重签模块与证书状态。",
                        "Run a target scan first to read attest module and cert status.");
        }
    }

    static String rejectMessage(KeyboxValidator.Result res) {
        if (res == null) {
            return Lang.t("无法读取所选文件。", "Cannot read selected file.");
        }
        String c = res.code();
        if (KeyboxValidator.CODE_EXPIRED.equals(c)) {
            return Lang.t(
                    "已拦截：该证书已于 " + res.expiryDate() + " 过期，原文件未改动。",
                    "Blocked: cert expired on " + res.expiryDate() + ". Existing keybox kept.");
        }
        if (KeyboxValidator.CODE_AOSP_SW.equals(c)) {
            return Lang.t(
                    "已拦截：该文件是公开测试证书（AOSP 软件测试根），无法通过硬件证明，原文件未改动。",
                    "Blocked: public AOSP test certificate cannot pass hardware attestation.");
        }
        if (KeyboxValidator.CODE_INVALID_XML.equals(c)) {
            return Lang.t(
                    "已拦截：不是合法的 keybox.xml（缺少 AndroidAttestation / Keybox / 证书链）。",
                    "Blocked: not a valid AndroidAttestation keybox.xml.");
        }
        if (KeyboxValidator.CODE_EMPTY_OR_TOO_LARGE.equals(c)) {
            return Lang.t(
                    "已拦截：文件为空或超过 256 KB。",
                    "Blocked: file is empty or exceeds 256 KB.");
        }
        return Lang.t(
                "已拦截：无法解析 X.509 证书链，原文件未改动。",
                "Blocked: failed to parse X.509 certificate chain.");
    }

    static void show(Context ctx, String rawValue, boolean spoofedModel,
                     Runnable onImportKeybox) {
        final Dialog dlg = new Dialog(ctx);
        dlg.requestWindowFeature(Window.FEATURE_NO_TITLE);

        LinearLayout sheet = new LinearLayout(ctx);
        sheet.setOrientation(LinearLayout.VERTICAL);
        sheet.setPadding(dp(ctx, 16), dp(ctx, 12), dp(ctx, 16), dp(ctx, 16));
        sheet.setLayoutParams(new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        // Grab handle
        View handle = new View(ctx);
        handle.setBackground(roundBox(ctx, STROKE, Color.TRANSPARENT, 2));
        LinearLayout.LayoutParams hlp = new LinearLayout.LayoutParams(dp(ctx, 32), dp(ctx, 4));
        hlp.gravity = Gravity.CENTER_HORIZONTAL;
        hlp.bottomMargin = dp(ctx, 12);
        handle.setLayoutParams(hlp);
        sheet.addView(handle);

        // Header row (14sp bold + 28dp close button)
        LinearLayout head = new LinearLayout(ctx);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        TextView title = label(ctx, Lang.t("硬件证明 Key", "Attestation Key"), 14f, FG, true);
        title.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));
        head.addView(title);

        TextView closeX = label(ctx, "✕", 12f, DIM, false);
        closeX.setGravity(Gravity.CENTER);
        closeX.setBackground(roundBox(ctx, CARD2, STROKE, 8));
        closeX.setLayoutParams(new LinearLayout.LayoutParams(dp(ctx, 28), dp(ctx, 28)));
        bindPress(closeX);
        closeX.setOnClickListener(v -> dlg.dismiss());
        head.addView(closeX);
        sheet.addView(head);

        LinearLayout body = new LinearLayout(ctx);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setLayoutParams(new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        // Single-surface status strip with 3dp left accent bar
        int stCol = statusColor(rawValue, spoofedModel);
        LinearLayout stRow = new LinearLayout(ctx);
        stRow.setOrientation(LinearLayout.HORIZONTAL);
        stRow.setBackground(roundBox(ctx, CARD2, STROKE, 8));
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(-1, -2);
        slp.topMargin = dp(ctx, 12);
        stRow.setLayoutParams(slp);

        View bar = new View(ctx);
        bar.setBackgroundColor(stCol);
        stRow.addView(bar, new LinearLayout.LayoutParams(dp(ctx, 3), -1));

        LinearLayout stInner = new LinearLayout(ctx);
        stInner.setOrientation(LinearLayout.VERTICAL);
        stInner.setPadding(dp(ctx, 12), dp(ctx, 10), dp(ctx, 12), dp(ctx, 10));
        stInner.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));

        String mod = KeyboxValidator.extractField(rawValue, "module");
        String rkp = KeyboxValidator.extractField(rawValue, "rkp");

        LinearLayout stTop = new LinearLayout(ctx);
        stTop.setOrientation(LinearLayout.HORIZONTAL);
        stTop.setGravity(Gravity.CENTER_VERTICAL);
        TextView stHead = label(ctx, shortLabel(rawValue, spoofedModel), 12f, stCol, true);
        stHead.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));
        stTop.addView(stHead);

        TextView modBadge = label(ctx,
                Lang.t("重签模块：", "Module: ") + moduleDisplayName(mod),
                9.5f, DIM, false);
        stTop.addView(modBadge);
        stInner.addView(stTop);

        TextView stAdvice = label(ctx, inlineAdvice(rawValue, spoofedModel), 10.5f, FG, false);
        stAdvice.setPadding(0, dp(ctx, 4), 0, 0);
        stInner.addView(stAdvice);

        StringBuilder meta = new StringBuilder();
        meta.append(certDisplayText(rawValue));
        if (!rkp.isEmpty() && !"none".equals(rkp)) {
            meta.append(" · ").append(Lang.t("RKP 辅件：", "RKP: ")).append(rkp);
        }
        meta.append(" · ").append(spoofedModel
                ? Lang.t("当前：已改机型", "Mode: spoofed")
                : Lang.t("当前：原机", "Mode: native"));
        TextView stMeta = label(ctx, meta.toString(), 9.5f, MUTE, false);
        stMeta.setPadding(0, dp(ctx, 4), 0, 0);
        stInner.addView(stMeta);

        String capLine = issuerCapLabel(rawValue);
        if (!capLine.isEmpty()) {
            TextView capTv = label(ctx, capLine, 9.5f, DIM, false);
            capTv.setPadding(0, dp(ctx, 2), 0, 0);
            stInner.addView(capTv);
        }
        stRow.addView(stInner);
        body.addView(stRow);

        // State-gated primary CTA (only active when a Keystore2 module is installed)
        boolean moduleReady = hasModule(rawValue);
        if (onImportKeybox != null) {
            TextView cta = new TextView(ctx);
            cta.setTextSize(12f);
            cta.setTypeface(Typeface.DEFAULT_BOLD);
            cta.setGravity(Gravity.CENTER);
            cta.setPadding(dp(ctx, 12), dp(ctx, 10), dp(ctx, 12), dp(ctx, 10));
            LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(-1, -2);
            clp.topMargin = dp(ctx, 12);
            cta.setLayoutParams(clp);
            if (moduleReady) {
                cta.setText(Lang.t("导入本地 keybox.xml", "Import local keybox.xml"));
                cta.setTextColor(BG);
                cta.setBackground(roundBox(ctx, CYAN, CYAN, 8));
                bindPress(cta);
                cta.setOnClickListener(v -> {
                    dlg.dismiss();
                    onImportKeybox.run();
                });
            } else {
                cta.setText(Lang.t("需先在 KSU / Magisk 安装重签模块",
                        "Install TEESimulator / TrickyStore KSU/Magisk module first"));
                cta.setTextColor(MUTE);
                cta.setBackground(roundBox(ctx, CARD2, STROKE, 8));
            }
            body.addView(cta);
        }

        // Hairline divider + collapsible guide
        View sep = new View(ctx);
        sep.setBackgroundColor(STROKE);
        LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(-1, 1);
        dlp.topMargin = dp(ctx, 12);
        dlp.bottomMargin = dp(ctx, 8);
        sep.setLayoutParams(dlp);
        body.addView(sep);

        final boolean[] guideOpen = new boolean[]{!moduleReady};
        LinearLayout guideToggle = new LinearLayout(ctx);
        guideToggle.setOrientation(LinearLayout.HORIZONTAL);
        guideToggle.setGravity(Gravity.CENTER_VERTICAL);
        guideToggle.setPadding(0, dp(ctx, 4), 0, dp(ctx, 4));
        TextView gLabel = label(ctx,
                Lang.t("为什么关系到改机型 & 模块配置指引", "Why this matters for model spoofing & setup"),
                10.5f, DIM, true);
        gLabel.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));
        TextView gArrow = label(ctx, guideOpen[0] ? "▾" : "▸", 10.5f, MUTE, false);
        guideToggle.addView(gLabel);
        guideToggle.addView(gArrow);
        body.addView(guideToggle);

        final LinearLayout guideContent = new LinearLayout(ctx);
        guideContent.setOrientation(LinearLayout.VERTICAL);
        guideContent.setPadding(0, dp(ctx, 4), 0, dp(ctx, 4));
        guideContent.setVisibility(guideOpen[0] ? View.VISIBLE : View.GONE);

        addGuideTitle(ctx, guideContent,
                Lang.t("为什么这个 Key 关系到改机型？", "Why does keybox affect model spoofing?"));
        addGuideLine(ctx, guideContent,
                Lang.t("Claude 在注册、登录、内购时会触发系统硬件证明（TEE Level 2），由芯片直接签发真实机型（品牌/型号/代号）。只靠应用层 Hook 改机型骗不过硬件签名，必须配合底层重签模块 + 有效 keybox.xml，把硬件证书里的 5 个机型字段一并改签成目标海外机型。",
                        "During sign-up, sign-in, and purchases, Claude runs Android TEE Level 2 hardware attestation that cryptographically signs your real brand/model/device. Java hooks alone cannot alter hardware signatures; a Keystore2 module + valid keybox.xml is required to re-sign those 5 fields."));

        addGuideTitle(ctx, guideContent,
                Lang.t("先分清两类 KernelSU / Magisk / APatch 模块", "Two distinct KernelSU / Magisk / APatch module roles"));
        addGuideLine(ctx, guideContent,
                Lang.t("• 重签引擎（用 Key）：TEESimulator（推荐，专治一加等 Broken TEE -49）、TrickyStore、OhMyKeymint。几乎所有 Root 机都能装，负责吃进 keybox.xml 替 App 签发证书，但本身变不出新 Key。",
                        "• Attest engine (uses keybox): TEESimulator, TrickyStore, OhMyKeymint. Works on almost any rooted phone, but needs a valid keybox.xml."));
        addGuideLine(ctx, guideContent,
                Lang.t("• RKP 签发器（领新 Key，按处理器选）：高通 KeyMint V2 可用 rkp-mini（每 12–14 天自动续签）、Duck-ToolBox 或 TeeForge-CD；联发科天玑可尝试 Duck-ToolBox 的 AIDL V1 通道（可配 RKP-Mfr-Auto-Match）；三星 Knox 或无 RKP 硬件的老机型无法自签，请手动导入外部有效 keybox.xml。",
                        "• RKP issuer (mints new keybox, SoC-dependent): Qualcomm KeyMint V2 supports rkp-mini / Duck-ToolBox / TeeForge-CD; MediaTek supports Duck-ToolBox AIDL V1 (optional RKP-Mfr-Auto-Match); Samsung Knox and legacy KeyMaster devices must import an external keybox.xml."));

        addGuideTitle(ctx, guideContent,
                Lang.t("导入与改机型联动", "Import & auto model sync"));
        addGuideLine(ctx, guideContent,
                Lang.t("点上方「导入本地 keybox.xml」：离线拦截已过期证书和公开测试证书，校验通过后自动部署到模块目录；后续切换目标机型自动同步五字段，切回原机无损还原。",
                        "Tap Import above: blocks expired and public test certs offline, deploys atomically, and syncs the 5 fields whenever you switch spoofed models."));

        body.addView(guideContent);

        bindPress(guideToggle);
        guideToggle.setOnClickListener(v -> {
            guideOpen[0] = !guideOpen[0];
            guideContent.setVisibility(guideOpen[0] ? View.VISIBLE : View.GONE);
            gArrow.setText(guideOpen[0] ? "▾" : "▸");
        });

        ScrollView scroll = new ScrollView(ctx);
        scroll.setVerticalScrollBarEnabled(false);
        scroll.setFillViewport(true);
        scroll.addView(body);
        sheet.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1f));

        presentBottomSheet(ctx, dlg, sheet);
    }

    static void showReject(Context ctx, KeyboxValidator.Result res,
                           Runnable onRetryImport, Runnable onShowGuide) {
        final Dialog dlg = new Dialog(ctx);
        dlg.requestWindowFeature(Window.FEATURE_NO_TITLE);

        LinearLayout body = new LinearLayout(ctx);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(ctx, 16), dp(ctx, 16), dp(ctx, 16), dp(ctx, 16));
        body.setLayoutParams(new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView title = label(ctx, Lang.t("keybox.xml 预检拦截", "keybox.xml rejected"), 14f, RED, true);
        body.addView(title);

        TextView msg = label(ctx, rejectMessage(res), 10.5f, FG, false);
        msg.setPadding(0, dp(ctx, 8), 0, dp(ctx, 14));
        body.addView(msg);

        LinearLayout row = new LinearLayout(ctx);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.END);

        if (onShowGuide != null) {
            TextView guideBtn = pillBtn(ctx, Lang.t("查看指引", "Guide"), DIM, CARD2, STROKE);
            guideBtn.setOnClickListener(v -> {
                dlg.dismiss();
                onShowGuide.run();
            });
            row.addView(guideBtn);
        }
        if (onRetryImport != null) {
            TextView retryBtn = pillBtn(ctx, Lang.t("重新选择", "Pick again"), BG, CYAN, CYAN);
            LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(-2, -2);
            rlp.leftMargin = dp(ctx, 8);
            retryBtn.setLayoutParams(rlp);
            retryBtn.setOnClickListener(v -> {
                dlg.dismiss();
                onRetryImport.run();
            });
            row.addView(retryBtn);
        }
        TextView okBtn = pillBtn(ctx, Lang.t("关闭", "Close"), FG, CARD2, STROKE);
        LinearLayout.LayoutParams olp = new LinearLayout.LayoutParams(-2, -2);
        olp.leftMargin = dp(ctx, 8);
        okBtn.setLayoutParams(olp);
        okBtn.setOnClickListener(v -> dlg.dismiss());
        row.addView(okBtn);

        body.addView(row);
        presentBottomSheet(ctx, dlg, body);
    }

    private static void addGuideTitle(Context ctx, LinearLayout parent, String text) {
        TextView h = label(ctx, text, 10.5f, FG, true);
        h.setPadding(0, dp(ctx, 7), 0, dp(ctx, 2));
        parent.addView(h);
    }

    private static void addGuideLine(Context ctx, LinearLayout parent, String text) {
        TextView d = label(ctx, text, 10.5f, DIM, false);
        d.setPadding(0, dp(ctx, 2), 0, dp(ctx, 2));
        parent.addView(d);
    }

    private static void presentBottomSheet(Context ctx, Dialog dialog, View content) {
        dialog.setCanceledOnTouchOutside(true);
        dialog.setContentView(content);
        UiSection.styleBottomSheetWindow(ctx, dialog.getWindow(), content,
                CARD, STROKE2, 16, 0.80f);
        dialog.show();
    }

    private static TextView label(Context ctx, String text, float sp, int color, boolean bold) {
        TextView tv = new TextView(ctx);
        tv.setText(text);
        tv.setTextSize(sp);
        tv.setTextColor(color);
        if (bold) tv.setTypeface(Typeface.DEFAULT_BOLD);
        return tv;
    }

    private static TextView pillBtn(Context ctx, String text, int fg, int fill, int stroke) {
        TextView tv = label(ctx, text, 10.5f, fg, true);
        tv.setPadding(dp(ctx, 12), dp(ctx, 7), dp(ctx, 12), dp(ctx, 7));
        tv.setBackground(roundBox(ctx, fill, stroke, 8));
        bindPress(tv);
        return tv;
    }

    private static void bindPress(View view) {
        view.setClickable(true);
        view.setOnTouchListener((v, e) -> {
            switch (e.getActionMasked()) {
                case MotionEvent.ACTION_DOWN:
                    v.animate().scaleX(0.985f).scaleY(0.985f).setDuration(70).start();
                    break;
                case MotionEvent.ACTION_UP:
                case MotionEvent.ACTION_CANCEL:
                    v.animate().scaleX(1f).scaleY(1f).setDuration(110)
                            .setInterpolator(new DecelerateInterpolator()).start();
                    break;
                default:
                    break;
            }
            return false;
        });
    }

    private static GradientDrawable roundBox(Context ctx, int fill, int stroke, int radDp) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(fill);
        gd.setCornerRadius(dp(ctx, radDp));
        if (stroke != Color.TRANSPARENT) {
            gd.setStroke(dp(ctx, 1), stroke);
        }
        return gd;
    }

    private static int dp(Context ctx, float v) {
        return UiSection.dp(ctx, v);
    }
}
