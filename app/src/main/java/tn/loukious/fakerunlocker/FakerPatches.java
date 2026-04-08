package tn.loukious.fakerunlocker;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

import org.luckypray.dexkit.DexKitBridge;
import org.luckypray.dexkit.query.FindClass;
import org.luckypray.dexkit.query.matchers.ClassMatcher;
import org.luckypray.dexkit.result.ClassData;

final class FakerPatches {

    // JNI class - not obfuscated (hardcoded in libaf_native.so)
    private static final String NATIVE_CLASS = "com.androidfaker.core.util.Native";

    private final String tag;
    private volatile boolean nativeHooked = false;

    FakerPatches(String tag) {
        this.tag = tag;
    }

    void installNativeBypass(final ClassLoader cl) {
        try {
            XposedHelpers.findAndHookMethod(
                    Runtime.class, "loadLibrary0",
                    ClassLoader.class, Class.class, String.class,
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            String lib = (String) param.args[2];
                            if ("af_native".equals(lib) && !nativeHooked) {
                                nativeHooked = true;
                                hookNativeDoInit(cl);
                                hookNativeGetDex(cl);
                            }
                        }
                    }
            );
            XposedBridge.log(tag + ": [OK] Runtime.loadLibrary0 interceptor installed");
        } catch (Throwable t1) {
            try {
                XposedHelpers.findAndHookMethod(
                        Runtime.class, "loadLibrary0",
                        ClassLoader.class, String.class,
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                String lib = (String) param.args[1];
                                if ("af_native".equals(lib) && !nativeHooked) {
                                    nativeHooked = true;
                                    hookNativeDoInit(cl);
                                    hookNativeGetDex(cl);
                                }
                            }
                        }
                );
                XposedBridge.log(tag + ": [OK] Runtime.loadLibrary0 interceptor installed (legacy)");
            } catch (Throwable t2) {
                XposedBridge.log(tag + ": [WARN] Falling back to direct native hooks");
                hookNativeDoInit(cl);
                hookNativeGetDex(cl);
            }
        }
    }

    void installDexKitPatches(DexKitBridge bridge, ClassLoader cl) {
        hookHookStateIsVipUser(bridge, cl);
    }

    private void hookNativeDoInit(ClassLoader cl) {
        try {
            XposedHelpers.findAndHookMethod(
                    NATIVE_CLASS, cl, "doInit", String.class,
                    XC_MethodReplacement.returnConstant(true)
            );
            XposedBridge.log(tag + ": [OK] Native.doInit -> true (anti-tamper bypassed)");
        } catch (Throwable t) {
            XposedBridge.log(tag + ": [FAIL] Native.doInit: " + t.getMessage());
        }
    }

    private void hookNativeGetDex(ClassLoader cl) {
        try {
            XposedHelpers.findAndHookMethod(
                    NATIVE_CLASS, cl, "getDex",
                    XC_MethodReplacement.returnConstant(new byte[0])
            );
            XposedBridge.log(tag + ": [OK] Native.getDex -> empty bytes");
        } catch (Throwable t) {
            XposedBridge.log(tag + ": [FAIL] Native.getDex: " + t.getMessage());
        }
    }

    private void hookHookStateIsVipUser(DexKitBridge bridge, ClassLoader cl) {
        try {
            ClassData cd = bridge.findClass(FindClass.create()
                    .matcher(ClassMatcher.create()
                            .usingStrings("isVipUser", "hookData", "simSlotCount", "exportDialogVisible")
                    )
            ).singleOrNull();

            if (cd != null) {
                Class<?> clazz = cd.getInstance(cl);
                for (Method m : clazz.getDeclaredMethods()) {
                    if (m.getReturnType() == Boolean.class
                            && m.getParameterCount() == 0
                            && (m.getModifiers() & Modifier.PUBLIC) != 0) {
                        XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(Boolean.TRUE));
                        XposedBridge.log(tag + ": [OK] " + cd.getName() + "." + m.getName() + "() -> TRUE (HookState.isVipUser)");
                        break;
                    }
                }
            } else {
                XposedBridge.log(tag + ": [FAIL] HookState class not found");
            }
        } catch (Throwable t) {
            XposedBridge.log(tag + ": [FAIL] HookState.isVipUser: " + t.getMessage());
        }
    }
}
