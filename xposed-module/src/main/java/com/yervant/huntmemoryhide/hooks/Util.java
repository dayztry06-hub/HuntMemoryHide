package com.yervant.huntmemoryhide.hooks;

import com.yervant.huntmemoryhide.Config;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedHelpers;

import java.io.PrintWriter;

/** Shared helpers used by the hook implementation. */
public final class Util {

    private Util() {}

    /** Wrap every PrintWriter argument in a filtering wrapper that drops
     *  lines mentioning our window names + indented continuation lines. */
    public static void wrapPrintWriters(XC_MethodHook.MethodHookParam p) {
        if (p == null || p.args == null) return;
        for (int i = 0; i < p.args.length; i++) {
            if (p.args[i] instanceof PrintWriter
                && !(p.args[i] instanceof FilteringPrintWriter)) {
                p.args[i] = new FilteringPrintWriter((PrintWriter) p.args[i]);
            }
        }
    }

    /** True if the given task-like object (RunningTaskInfo, RecentTaskInfo,
     *  Task, ActivityRecord) references one of our hidden packages.
     *  Null-safe. */
    public static boolean isHiddenTask(Object task) {
        if (task == null) return false;
        for (String f : new String[]{"baseActivity", "topActivity", "origActivity",
                                     "realActivity", "mActivityComponent",
                                     "mTopActivityComponent"}) {
            try {
                Object cn = XposedHelpers.getObjectField(task, f);
                if (cn == null) continue;
                String pkg = (String) XposedHelpers.callMethod(cn, "getPackageName");
                if (Config.isHidden(pkg)) return true;
            } catch (Throwable ignore) {}
        }
        // baseIntent.getComponent() pathway
        try {
            Object intent = XposedHelpers.getObjectField(task, "baseIntent");
            if (intent != null) {
                Object cn = XposedHelpers.callMethod(intent, "getComponent");
                if (cn != null) {
                    String pkg = (String) XposedHelpers.callMethod(cn, "getPackageName");
                    if (Config.isHidden(pkg)) return true;
                }
            }
        } catch (Throwable ignore) {}
        return false;
    }

    /**
     * PrintWriter that drops any line containing one of Config's target
     * strings AND any indented continuation lines that belong to that block.
     */
    public static final class FilteringPrintWriter extends PrintWriter {
        private final PrintWriter inner;
        private final StringBuilder buf = new StringBuilder();
        private boolean skipBlock = false;

        public FilteringPrintWriter(PrintWriter inner) {
            super(inner);
            this.inner = inner;
        }

        @Override public void write(String s, int off, int len) {
            buf.append(s, off, off + len);
            flushLines();
        }
        @Override public void write(char[] c, int off, int len) {
            buf.append(c, off, len);
            flushLines();
        }
        @Override public void write(String s)       { write(s, 0, s.length()); }
        @Override public void println(String s)     { buf.append(s).append('\n'); flushLines(); }
        @Override public void println()             { buf.append('\n'); flushLines(); }
        @Override public void flush()               { flushLines(); inner.flush(); }
        @Override public void close()               { flushLines(); inner.close(); }

        private void flushLines() {
            int nl;
            while ((nl = buf.indexOf("\n")) != -1) {
                String line = buf.substring(0, nl);
                buf.delete(0, nl + 1);
                if (Config.lineHasTarget(line)) {
                    skipBlock = true;
                    continue;
                }
                if (skipBlock) {
                    // Indented lines belong to the current (hidden) block
                    if (line.startsWith("  ") || line.startsWith("\t")) continue;
                    skipBlock = false;
                }
                inner.println(line);
            }
        }
    }
}
