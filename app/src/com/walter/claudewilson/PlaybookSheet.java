package com.walter.claudewilson;

import android.app.Dialog;
import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.animation.DecelerateInterpolator;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.walter.claudewilson.model.PlaybookPolicy;

import java.util.List;

/**
 * Pure shortcut-launcher BottomSheet for the 3 account workflows ({@code 新号 / 现号 / 封号重生}).
 *
 * <p>Deliberately stateless in presentation: uniform numbered steps with zero checkmarks, zero
 * dynamic status highlights, and zero secondary descriptions — each row is a clean one-tap
 * shortcut straight to its corresponding tool.
 */
final class PlaybookSheet {
    private static final int BG = UiSection.BG;
    private static final int CARD = UiSection.CARD;
    private static final int CARD2 = UiSection.CARD2;
    private static final int STROKE = UiSection.STROKE;
    private static final int FG = UiSection.FG;
    private static final int DIM = UiSection.DIM;
    private static final int CYAN = UiSection.CYAN;
    private static final int AMBER = UiSection.AMBER;

    interface Actions {
        void onModeSelected(PlaybookPolicy.Mode mode);
        void probeNetwork();
        void backupTarget();
        void openDataClean();
        void spoofDevice();
        void alignEgress();
        void armBodyguard();
    }

    private PlaybookSheet() {
    }

    static void show(final Context ctx,
                     final PlaybookPolicy.Mode initialMode,
                     final Actions actions) {
        if (ctx == null || actions == null) return;

        final Dialog dlg = new Dialog(ctx);
        dlg.requestWindowFeature(Window.FEATURE_NO_TITLE);

        final PlaybookPolicy.Mode[] activeMode = new PlaybookPolicy.Mode[]{
                initialMode == null ? PlaybookPolicy.Mode.NEW_ACCOUNT : initialMode};

        LinearLayout sheet = new LinearLayout(ctx);
        sheet.setOrientation(LinearLayout.VERTICAL);
        sheet.setPadding(dp(ctx, 16), dp(ctx, 12), dp(ctx, 16), dp(ctx, 18));

        View handle = new View(ctx);
        handle.setBackground(box(ctx, STROKE, Color.TRANSPARENT, 2));
        LinearLayout.LayoutParams hlp = new LinearLayout.LayoutParams(dp(ctx, 32), dp(ctx, 4));
        hlp.gravity = Gravity.CENTER_HORIZONTAL;
        hlp.bottomMargin = dp(ctx, 12);
        sheet.addView(handle, hlp);

        LinearLayout head = new LinearLayout(ctx);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        TextView title = label(ctx, Lang.t("操作流程", "Playbook", "操作手順"), 14.5f, FG, true);
        title.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));
        head.addView(title);

        final TextView noCleanPill = label(ctx, Lang.t("勿清理", "Keep data", "消去禁止"), 9.5f, AMBER, true);
        noCleanPill.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        noCleanPill.setPadding(dp(ctx, 7), dp(ctx, 3), dp(ctx, 7), dp(ctx, 3));
        noCleanPill.setBackground(box(ctx, 0x1AE5A93B, 0x66E5A93B, 8));
        LinearLayout.LayoutParams nlp = new LinearLayout.LayoutParams(-2, -2);
        nlp.rightMargin = dp(ctx, 8);
        head.addView(noCleanPill, nlp);

        TextView closeX = label(ctx, "✕", 12f, DIM, false);
        closeX.setGravity(Gravity.CENTER);
        closeX.setBackground(box(ctx, CARD2, STROKE, 8));
        closeX.setLayoutParams(new LinearLayout.LayoutParams(dp(ctx, 28), dp(ctx, 28)));
        bindPress(closeX);
        closeX.setOnClickListener(v -> dlg.dismiss());
        head.addView(closeX);
        sheet.addView(head);

        final LinearLayout segTrack = new LinearLayout(ctx);
        segTrack.setOrientation(LinearLayout.HORIZONTAL);
        segTrack.setPadding(dp(ctx, 3), dp(ctx, 3), dp(ctx, 3), dp(ctx, 3));
        segTrack.setBackground(box(ctx, BG, STROKE, 11));
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(-1, -2);
        slp.topMargin = dp(ctx, 12);
        sheet.addView(segTrack, slp);

        final LinearLayout listHost = new LinearLayout(ctx);
        listHost.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams llp = new LinearLayout.LayoutParams(-1, -2);
        llp.topMargin = dp(ctx, 10);
        sheet.addView(listHost, llp);

        final Runnable[] render = new Runnable[1];
        render[0] = () -> {
            noCleanPill.setVisibility(activeMode[0] == PlaybookPolicy.Mode.EXISTING_ACCOUNT
                    ? View.VISIBLE : View.GONE);

            segTrack.removeAllViews();
            addModeTab(ctx, segTrack, PlaybookPolicy.Mode.NEW_ACCOUNT,
                    Lang.t("新号", "New", "新規"), activeMode[0] == PlaybookPolicy.Mode.NEW_ACCOUNT,
                    m -> {
                        activeMode[0] = m;
                        actions.onModeSelected(m);
                        render[0].run();
                    });
            addModeTab(ctx, segTrack, PlaybookPolicy.Mode.EXISTING_ACCOUNT,
                    Lang.t("现号", "Active", "既存"), activeMode[0] == PlaybookPolicy.Mode.EXISTING_ACCOUNT,
                    m -> {
                        activeMode[0] = m;
                        actions.onModeSelected(m);
                        render[0].run();
                    });
            addModeTab(ctx, segTrack, PlaybookPolicy.Mode.BANNED_REBIRTH,
                    Lang.t("封号重生", "Rebirth", "再出発"), activeMode[0] == PlaybookPolicy.Mode.BANNED_REBIRTH,
                    m -> {
                        activeMode[0] = m;
                        actions.onModeSelected(m);
                        render[0].run();
                    });

            listHost.removeAllViews();
            List<PlaybookPolicy.StepId> steps = PlaybookPolicy.stepsFor(activeMode[0]);
            for (int i = 0; i < steps.size(); i++) {
                final PlaybookPolicy.StepId stepId = steps.get(i);
                if (i > 0) {
                    View hair = new View(ctx);
                    hair.setBackgroundColor(0x551E3136);
                    listHost.addView(hair, new LinearLayout.LayoutParams(-1, 1));
                }
                listHost.addView(buildRow(ctx, i + 1, stepId, () -> {
                    dlg.dismiss();
                    dispatch(stepId, actions);
                }));
            }
        };

        render[0].run();
        dlg.setContentView(sheet);
        UiSection.styleBottomSheetWindow(ctx, dlg.getWindow(), sheet, CARD, STROKE, 18, 0.84f);
        dlg.show();
    }

    private static void addModeTab(Context ctx, LinearLayout track,
                                   final PlaybookPolicy.Mode mode, String text,
                                   boolean active,
                                   final java.util.function.Consumer<PlaybookPolicy.Mode> onPick) {
        TextView tv = label(ctx, text, 11f, active ? CYAN : DIM, active);
        tv.setGravity(Gravity.CENTER);
        tv.setSingleLine(true);
        tv.setPadding(dp(ctx, 6), dp(ctx, 6), dp(ctx, 6), dp(ctx, 6));
        tv.setBackground(active ? box(ctx, CARD2, 0x552EC4B6, 8) : null);
        tv.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));
        bindPress(tv);
        tv.setOnClickListener(v -> onPick.accept(mode));
        track.addView(tv);
    }

    private static LinearLayout buildRow(Context ctx, int index,
                                         PlaybookPolicy.StepId stepId, Runnable onTap) {
        LinearLayout row = new LinearLayout(ctx);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(ctx, 2), dp(ctx, 11), dp(ctx, 2), dp(ctx, 11));

        TextView num = new TextView(ctx);
        num.setText(String.valueOf(index));
        num.setTextSize(10f);
        num.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        num.setGravity(Gravity.CENTER);
        num.setTextColor(DIM);
        num.setBackground(box(ctx, CARD2, STROKE, 10));
        LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(dp(ctx, 20), dp(ctx, 20));
        dlp.rightMargin = dp(ctx, 10);
        row.addView(num, dlp);

        TextView title = label(ctx, stepTitle(stepId), 12f, FG, false);
        title.setSingleLine(true);
        title.setEllipsize(TextUtils.TruncateAt.END);
        title.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));
        row.addView(title);

        TextView go = label(ctx, stepCta(stepId) + " ›", 10.5f, CYAN, false);
        go.setTypeface(Typeface.MONOSPACE);
        go.setSingleLine(true);
        go.setPadding(dp(ctx, 8), dp(ctx, 4), dp(ctx, 4), dp(ctx, 4));
        LinearLayout.LayoutParams glp = new LinearLayout.LayoutParams(-2, -2);
        glp.leftMargin = dp(ctx, 6);
        row.addView(go, glp);

        bindPress(row);
        row.setOnClickListener(v -> onTap.run());
        return row;
    }

    private static void dispatch(PlaybookPolicy.StepId id, Actions actions) {
        switch (id) {
            case PROBE_EXIT:
            case CHANGE_EXIT_IP:
                actions.probeNetwork();
                break;
            case BACKUP_CURRENT:
                actions.backupTarget();
                break;
            case CLEAN_AND_ROTATE:
                actions.openDataClean();
                break;
            case SPOOF_DEVICE_KEY:
                actions.spoofDevice();
                break;
            case ALIGN_PERSONA:
                actions.alignEgress();
                break;
            case ARM_BODYGUARD:
                actions.armBodyguard();
                break;
            default:
                break;
        }
    }

    private static String stepTitle(PlaybookPolicy.StepId id) {
        switch (id) {
            case PROBE_EXIT: return Lang.t("探测出口 IP", "Probe exit IP", "出口 IP 測定");
            case CHANGE_EXIT_IP: return Lang.t("更换新出口 IP", "Switch exit IP", "新出口 IP へ切替");
            case BACKUP_CURRENT: return Lang.t("备份当前账号", "Backup snapshot", "現アカウント保存");
            case CLEAN_AND_ROTATE: return Lang.t("清理旧号与 ID", "Clean & rotate ID", "旧データ・ID 消去");
            case SPOOF_DEVICE_KEY: return Lang.t("机型与硬件证明", "Model & Key", "機種・証明 Key");
            case ALIGN_PERSONA: return Lang.t("对齐地区人设", "Align persona", "地域ペルソナ同期");
            case ARM_BODYGUARD: return Lang.t("开启强杀保镖", "Arm bodyguard", "強制保護を有効化");
            default: return "";
        }
    }

    private static String stepCta(PlaybookPolicy.StepId id) {
        switch (id) {
            case PROBE_EXIT:
            case CHANGE_EXIT_IP: return Lang.t("测出口", "Probe", "測定");
            case BACKUP_CURRENT: return Lang.t("备份", "Backup", "保存");
            case CLEAN_AND_ROTATE: return Lang.t("去清理", "Clean", "消去");
            case SPOOF_DEVICE_KEY: return Lang.t("配置", "Setup", "設定");
            case ALIGN_PERSONA: return Lang.t("对齐", "Align", "同期");
            case ARM_BODYGUARD: return Lang.t("开启", "Arm", "有効");
            default: return "";
        }
    }

    private static TextView label(Context ctx, String text, float sp, int color, boolean bold) {
        TextView tv = new TextView(ctx);
        tv.setText(text);
        tv.setTextSize(sp);
        tv.setTextColor(color);
        if (bold) tv.setTypeface(Typeface.DEFAULT_BOLD);
        return tv;
    }

    private static GradientDrawable box(Context ctx, int fill, int stroke, int radiusDp) {
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(fill);
        bg.setCornerRadius(dp(ctx, radiusDp));
        bg.setStroke(dp(ctx, 1), stroke);
        return bg;
    }

    private static int dp(Context ctx, int v) {
        return Math.round(v * ctx.getResources().getDisplayMetrics().density);
    }

    private static void bindPress(View view) {
        view.setClickable(true);
        view.setOnTouchListener((v, e) -> {
            switch (e.getActionMasked()) {
                case MotionEvent.ACTION_DOWN:
                    v.animate().scaleX(0.985f).scaleY(0.985f).setDuration(80).start();
                    break;
                case MotionEvent.ACTION_UP:
                case MotionEvent.ACTION_CANCEL:
                    v.animate().scaleX(1f).scaleY(1f).setDuration(120)
                            .setInterpolator(new DecelerateInterpolator()).start();
                    break;
                default:
                    break;
            }
            return false;
        });
    }
}
