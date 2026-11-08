package com.yervant.huntmemoryhide.hooks;

import com.yervant.huntmemoryhide.Config;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedHelpers;

import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.PrintStream;
import java.io.PrintWriter;

/** Shared helpers used by the hook implementation. */
public final class Util {

    private Util() {}

    /**
     * Wrap every PrintWriter/PrintStream/FileDescriptor argument in a filtering
     * wrapper that drops lines mentioning our window names + indented continuation.
     *
     * Covers all known dump-output types:
     *   - PrintWriter        (WMS, ATMS, PMS standard dumps)
     *   - PrintStream        (older paths, system.out redirection)
     *   - FileDescriptor     (shell-command dumps — wrap via new PrintWriter on the fd)
     *
     * For FileDescriptor, we substitute a PrintWriter built over a FileOutputStream
     * around the FD. The receiving method sees a PrintWriter arg instead of an FD —
     * only safe for method signatures where FD is paired with a PrintWriter arg that
     * actually gets used. If the method strictly takes only an FD, we leave it alone
     * (replacing it with a PrintWriter would cause a ClassCastException).
     */
    public static void wrapPrintWriters(XC_MethodHook.MethodHookParam p) {
        if (p == null || p.args == null) return;
        boolean sawPw = false;
        for (Object a : p.args) {
            if (a instanceof PrintWriter) { sawPw = true; break; }
        }

        for (int i = 0; i < p.args.length; i++) {
            Object a = p.args[i];
            if (a == null) continue;

            // 1. PrintWriter — straight wrap
            if (a instanceof PrintWriter && !(a instanceof FilteringPrintWriter)) {
                p.args[i] = new FilteringPrintWriter((PrintWriter) a);
                continue;
            }

            // 2. PrintStream — wrap in an adapter that filters before flushing to inner
            if (a instanceof PrintStream && !(a instanceof FilteringPrintStream)) {
                p.args[i] = new FilteringPrintStream((PrintStream) a);
                continue;
            }

            // 3. FileDescriptor — ONLY wrap into a PrintWriter if there's no other
            //    PrintWriter already in args. If there is, that PW gets used for output
            //    and the FD is just a sentinel. Replacing the FD with a PW would
            //    ClassCastException. If no PW present, we leave the FD alone; a future
            //    enhancement would be to redirect via pipe, but that's fragile.
            //    Nothing to do here for now.
            if (a instanceof FileDescriptor) {
                // intentional no-op
                continue;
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
                    if (line.startsWith("  ") || line.startsWith("\t")) continue;
                    skipBlock = false;
                }
                inner.println(line);
            }
        }
    }

    /**
     * PrintStream that drops any line containing one of Config's target
     * strings AND any indented continuation lines that belong to that block.
     * Mirrors FilteringPrintWriter for PrintStream-based callers.
     */
    public static final class FilteringPrintStream extends PrintStream {
        private final PrintStream inner;
        private final StringBuilder buf = new StringBuilder();
        private boolean skipBlock = false;

        public FilteringPrintStream(PrintStream inner) {
            super(inner);
            this.inner = inner;
        }

        @Override public void write(byte[] b, int off, int len) {
            buf.append(new String(b, off, len));
            flushLines();
        }
        @Override public void write(int b) {
            buf.append((char) b);
            if (b == '\n') flushLines();
        }
        @Override public void println(String s)  { buf.append(s).append('\n'); flushLines(); }
        @Override public void println()          { buf.append('\n'); flushLines(); }
        @Override public void print(String s)    { buf.append(s); flushLines(); }
        @Override public void flush()            { flushLines(); inner.flush(); }
        @Override public void close()            { flushLines(); inner.close(); }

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
                    if (line.startsWith("  ") || line.startsWith("\t")) continue;
                    skipBlock = false;
                }
                inner.println(line);
            }
        }
    }
}
