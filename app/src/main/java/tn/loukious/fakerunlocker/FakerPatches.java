package tn.loukious.fakerunlocker;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

import org.luckypray.dexkit.DexKitBridge;
import org.luckypray.dexkit.query.FindClass;
import org.luckypray.dexkit.query.FindMethod;
import org.luckypray.dexkit.query.matchers.ClassMatcher;
import org.luckypray.dexkit.query.matchers.FieldMatcher;
import org.luckypray.dexkit.query.matchers.FieldsMatcher;
import org.luckypray.dexkit.query.matchers.MethodMatcher;
import org.luckypray.dexkit.result.ClassData;
import org.luckypray.dexkit.result.MethodData;

final class FakerPatches {

    private static final String NATIVE_CLASS = "com.androidfaker.core.util.Native";
    private static final String HOOK_CONFIG_CLASS = "com.androidfaker.data.repository.util.HookConfig";
    private static final String MODULE_MAIN_CLASS = "com.android1500.androidfaker.data.loader.ModuleMain";
    private static final String SIGNATURE_VALIDATOR_CLASS = "kotlin.ep5";
    private static final String FALLBACK_SIGNATURE_HASH = "A925ABEC4F662D1B8FA1253C086BB0950B2EBA0A9C457151CC12A243F6A75440";
    private static final String DEX_CACHE_PATH = "/data/local/tmp/faker_spoofing_dex.bin";
    private static final long FAR_FUTURE_EPOCH_SECONDS = 4102444800L;

    private final String tag;
    private volatile boolean nativeHooked = false;
    private volatile boolean classLoadWatcherInstalled = false;

    // Discovered classloaders where Android Faker's classes live.
    // The classLoadWatcher populates this during FindClass (inside JNI_OnLoad),
    // and the loadLibrary0 afterHook uses it to re-hook AFTER RegisterNatives.
    private final java.util.Set<ClassLoader> discoveredFakerLoaders = java.util.Collections
            .synchronizedSet(new java.util.LinkedHashSet<ClassLoader>());

    FakerPatches(String tag) {
        this.tag = tag;
    }

    void installUiAppNativeBypass(final ClassLoader cl) {
        installNativeBypass(cl, true, true, true, false);
    }

    /**
     * Extracts and caches the spoofing DEX to a world-readable location so that
     * target app processes can load it without needing PackageManager access.
     * A sidecar stamp file records the Faker APK's lastModified time so we can
     * detect when the cache is outdated after an app update.
     */
    void cacheDecryptedDex(String fakerApkPath) {
        try {
            java.io.File apkFile = new java.io.File(fakerApkPath);
            long apkStamp = apkFile.lastModified();

            // Skip re-caching if the stamp hasn't changed (same APK version)
            java.io.File stampFile = new java.io.File(DEX_CACHE_PATH + ".stamp");
            if (stampFile.isFile()) {
                try {
                    String existing = new java.util.Scanner(stampFile).useDelimiter("\\A").next().trim();
                    if (String.valueOf(apkStamp).equals(existing)) {
                        XposedBridge.log(tag + ": DEX cache up-to-date, skipping re-cache");
                        return;
                    }
                } catch (Throwable ignored) {}
            }

            byte[] dex = DexExtractor.extractFromApk(fakerApkPath);
            if (dex == null || dex.length == 0) {
                XposedBridge.log(tag + ": [WARN] Could not extract DEX for caching");
                return;
            }

            // Write DEX cache
            java.io.File cacheFile = new java.io.File(DEX_CACHE_PATH);
            java.io.FileOutputStream fos = new java.io.FileOutputStream(cacheFile);
            fos.write(dex);
            fos.close();
            cacheFile.setReadable(true, false);

            // Write stamp (APK lastModified)
            java.io.FileOutputStream sfos = new java.io.FileOutputStream(stampFile);
            sfos.write(String.valueOf(apkStamp).getBytes());
            sfos.close();
            stampFile.setReadable(true, false);

            XposedBridge.log(tag + ": [OK] Cached DEX to " + DEX_CACHE_PATH
                    + " (" + dex.length + " bytes, stamp=" + apkStamp + ")");
        } catch (Throwable t) {
            XposedBridge.log(tag + ": [WARN] DEX cache write failed: " + t.getMessage());
        }
    }

    /**
     * Prevents the native kill thread from spawning in target apps while enabling
     * spoofing.
     *
     * The kill thread is spawned during doInit() (called from
     * JNI_OnLoad/.init_array).
     * Blocking the library load entirely prevents the kill thread AND keeps native
     * methods unbound — allowing Xposed to hook them reliably.
     *
     * DEX source priority:
     * 1. Direct .so from nativeLibraryDir (if extracted to disk)
     * 2. .so from inside the Faker APK ZIP via PackageManager
     */
    void installTargetAppNativeStability(final ClassLoader cl, final String nativeLibraryDir) {
        XposedBridge.log(tag + ": Installing target-app native stability (block + lazy DEX extraction)");

        // Step 1: Block af_native from loading entirely.
        // This prevents the kill thread spawned in JNI_OnLoad AND keeps native methods
        // unbound (no RegisterNatives), so Xposed can hook them cleanly below.
        XposedBridge.hookAllMethods(Runtime.class, "loadLibrary0", new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                String lib = null;
                if (param.args.length == 2 && param.args[1] instanceof String)
                    lib = (String) param.args[1];
                else if (param.args.length == 3 && param.args[2] instanceof String)
                    lib = (String) param.args[2];
                if ("af_native".equals(lib)) {
                    XposedBridge.log(tag + ": [BLOCKED] System.loadLibrary(\"af_native\") — kill thread prevention");
                    param.setResult(null);
                }
            }
        });

        // Step 2: Watch for NATIVE_CLASS being loaded, then extract + serve the DEX
        // lazily.
        //
        // WHY LAZY: extractDexPayload() calls findFakerApkPath() which needs
        // ActivityThread.currentActivityThread() to have a valid context. At
        // handleLoadPackage time that context is often null, so strategy 2 silently
        // fails. By the time loadClass fires for NATIVE_CLASS the process is far
        // enough along that PackageManager works reliably.
        XposedBridge.hookAllMethods(ClassLoader.class, "loadClass", new XC_MethodHook() {
            private volatile boolean hooksInstalled = false;

            @Override
            protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                if (hooksInstalled)
                    return;
                if (param.args == null || param.args.length == 0
                        || !(param.args[0] instanceof String))
                    return;
                if (!NATIVE_CLASS.equals((String) param.args[0]))
                    return;
                Object loadedClass = param.getResult();
                if (!(loadedClass instanceof Class<?>))
                    return;

                Class<?> nativeClass = (Class<?>) loadedClass;
                boolean ok = false;

                // Hook doInit(String) → always return true (bypasses anti-tamper check)
                try {
                    XposedHelpers.findAndHookMethod(nativeClass, "doInit", String.class,
                            XC_MethodReplacement.returnConstant(true));
                    XposedBridge.log(tag + ": [OK] Native.doInit → true");
                    ok = true;
                } catch (Throwable t) {
                    XposedBridge.log(tag + ": [FAIL] doInit hook: " + t.getMessage());
                }

                // Lazy extraction — deferred to here so ActivityThread/PM is available.
                // nativeLibraryDir is the target app's dir (wrong for libaf_native.so),
                // but extractDexPayload will also try the Faker app via PackageManager
                // (strategy 2) and the embedded fallback (strategy 3).
                final byte[] dexPayload = extractDexPayload(nativeLibraryDir);
                XposedBridge.log(tag + ": [Lazy] DEX payload: "
                        + (dexPayload != null ? dexPayload.length + " bytes" : "null — all strategies failed"));

                if (dexPayload != null && dexPayload.length > 0) {
                    try {
                        XposedHelpers.findAndHookMethod(nativeClass, "getDex",
                                new XC_MethodReplacement() {
                                    @Override
                                    protected Object replaceHookedMethod(MethodHookParam p) {
                                        XposedBridge.log(tag + ": [SERVED] getDex() → "
                                                + dexPayload.length + " bytes");
                                        return dexPayload;
                                    }
                                });
                        XposedBridge.log(tag + ": [OK] Native.getDex → " + dexPayload.length + " bytes");
                        ok = true;
                    } catch (Throwable t) {
                        XposedBridge.log(tag + ": [FAIL] getDex hook: " + t.getMessage());
                    }
                } else {
                    XposedBridge.log(tag + ": [FAIL] getDex: all extraction strategies returned null");
                }

                if (ok)
                    hooksInstalled = true;
            }
        });
    }

    /**
     * Extracts the DEX payload using multiple strategies in order:
     * 0. Cached DEX from /data/local/tmp/ (if fresh according to stamp)
     * 1. Direct .so from nativeLibraryDir (works when .so is extracted to disk)
     * 2. .so from inside the Faker APK via PackageManager
     * 3. Stale cache fallback (better than nothing)
     *
     * If strategy 1 or 2 succeeds, the cache is updated for future use.
     */
    private byte[] extractDexPayload(String nativeLibraryDir) {
        // Check if we can detect a stale cache by comparing the stamp to the Faker APK
        boolean cacheIsFresh = true;
        try {
            android.content.pm.ApplicationInfo fakerInfo = getFakerApplicationInfo();
            if (fakerInfo != null && fakerInfo.sourceDir != null) {
                long apkStamp = new java.io.File(fakerInfo.sourceDir).lastModified();
                java.io.File stampFile = new java.io.File(DEX_CACHE_PATH + ".stamp");
                if (stampFile.isFile()) {
                    String existing = new java.util.Scanner(stampFile).useDelimiter("\\A").next().trim();
                    cacheIsFresh = String.valueOf(apkStamp).equals(existing);
                    if (!cacheIsFresh) {
                        XposedBridge.log(tag + ": Cache stamp mismatch — Faker was updated");
                    }
                }
            }
        } catch (Throwable ignored) {
            // Can't verify freshness (e.g. AppsFilter blocks PM) — trust the cache
        }

        // Strategy 0: Read cached DEX (fast path, only if fresh)
        if (cacheIsFresh) {
            try {
                java.io.File cached = new java.io.File(DEX_CACHE_PATH);
                if (cached.isFile() && cached.length() > 0) {
                    byte[] dex = readFileBytes(cached);
                    if (dex != null && dex[0] == 'd' && dex[1] == 'e' && dex[2] == 'x') {
                        XposedBridge.log(tag + ": [OK] DEX from cache: " + dex.length + " bytes");
                        return dex;
                    }
                }
            } catch (Throwable ignored) {
            }
        }

        // Strategy 1: Direct path from on-disk .so
        try {
            byte[] dex = DexExtractor.extract(nativeLibraryDir);
            if (dex != null && dex.length > 0) {
                XposedBridge.log(tag + ": [OK] DEX from dir: " + dex.length + " bytes");
                updateCache(dex);
                return dex;
            }
        } catch (Throwable ignored) {
        }

        // Strategy 1b: Faker app's own nativeLibraryDir (when extractNativeLibs=true)
        try {
            android.content.pm.ApplicationInfo fakerInfo = getFakerApplicationInfo();
            if (fakerInfo != null && fakerInfo.nativeLibraryDir != null
                    && !fakerInfo.nativeLibraryDir.equals(nativeLibraryDir)) {
                byte[] dex = DexExtractor.extract(fakerInfo.nativeLibraryDir);
                if (dex != null && dex.length > 0) {
                    XposedBridge.log(tag + ": [OK] DEX from Faker lib dir: " + dex.length + " bytes");
                    updateCache(dex);
                    return dex;
                }
            }
        } catch (Throwable ignored) {
        }

        // Strategy 2: Extract .so from inside the Faker APK via PackageManager
        try {
            android.content.pm.ApplicationInfo fakerInfo = getFakerApplicationInfo();
            if (fakerInfo != null && fakerInfo.sourceDir != null) {
                byte[] dex = DexExtractor.extractFromApk(fakerInfo.sourceDir);
                if (dex != null && dex.length > 0) {
                    XposedBridge.log(tag + ": [OK] DEX from Faker APK (PM): " + dex.length + " bytes");
                    updateCache(dex);
                    return dex;
                }
            }
        } catch (Throwable ignored) {
        }

        // Strategy 3: Use stale cache rather than nothing
        if (!cacheIsFresh) {
            try {
                java.io.File cached = new java.io.File(DEX_CACHE_PATH);
                if (cached.isFile() && cached.length() > 0) {
                    byte[] dex = readFileBytes(cached);
                    if (dex != null && dex[0] == 'd' && dex[1] == 'e' && dex[2] == 'x') {
                        XposedBridge.log(tag + ": [WARN] Using stale DEX cache: " + dex.length + " bytes");
                        return dex;
                    }
                }
            } catch (Throwable ignored) {
            }
        }

        XposedBridge.log(tag + ": [FAIL] All DEX extraction strategies failed");
        return null;
    }

    /** Writes DEX bytes to the cache file (best-effort). */
    private void updateCache(byte[] dex) {
        try {
            java.io.File cacheFile = new java.io.File(DEX_CACHE_PATH);
            java.io.FileOutputStream fos = new java.io.FileOutputStream(cacheFile);
            fos.write(dex);
            fos.close();
            cacheFile.setReadable(true, false);
        } catch (Throwable ignored) {
        }
    }

    /** Reads all bytes from a file. */
    private static byte[] readFileBytes(java.io.File file) throws java.io.IOException {
        byte[] buf = new byte[(int) file.length()];
        java.io.FileInputStream fis = new java.io.FileInputStream(file);
        int pos = 0;
        while (pos < buf.length) {
            int n = fis.read(buf, pos, buf.length - pos);
            if (n < 0) break;
            pos += n;
        }
        fis.close();
        return (pos == buf.length) ? buf : null;
    }

    /**
     * Resolves Android Faker's ApplicationInfo via the system context
     * PackageManager.
     */
    private android.content.pm.ApplicationInfo getFakerApplicationInfo() {
        try {
            Object activityThread = Class.forName("android.app.ActivityThread")
                    .getMethod("currentActivityThread").invoke(null);
            if (activityThread == null)
                return null;

            android.content.Context systemContext = (android.content.Context) activityThread.getClass()
                    .getMethod("getSystemContext").invoke(activityThread);
            if (systemContext == null)
                return null;

            return systemContext.getPackageManager()
                    .getApplicationInfo("com.android1500.androidfaker", 0);
        } catch (Throwable t) {
            return null;
        }
    }


    private void installNativeBypass(
            final ClassLoader cl,
            final boolean hookDoInit,
            final boolean hookGetDex,
            final boolean forceDoInitTrue,
            final boolean installTargetSignatureGuards) {
        XposedBridge.log(tag + ": Native bypass mode doInit=" + hookDoInit + " getDex=" + hookGetDex);

        // Step 1: classLoadWatcher discovers the correct classloader(s) during
        // FindClass.
        // It does NOT hook doInit here (RegisterNatives would overwrite it).
        // It only saves the classloader for later use.
        installClassLoadWatcher(cl, installTargetSignatureGuards);

        // Step 2: loadLibrary0 afterHook fires AFTER JNI_OnLoad (including
        // RegisterNatives).
        // At this point, we have the correct classloader(s) saved from Step 1,
        // and we can safely hook doInit without RegisterNatives overwriting us.
        XposedBridge.hookAllMethods(Runtime.class, "loadLibrary0", new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                String lib = null;
                if (param.args.length == 2 && param.args[1] instanceof String)
                    lib = (String) param.args[1];
                else if (param.args.length == 3 && param.args[2] instanceof String)
                    lib = (String) param.args[2];

                if (!"af_native".equals(lib))
                    return;

                XposedBridge.log(tag + ": [EVENT] af_native loaded — hooking AFTER RegisterNatives");

                boolean hooked = false;

                // Use ALL discovered classloaders (from classLoadWatcher + runtime caller +
                // fallbacks)
                ClassLoader runtimeLoader = resolveRuntimeCallerClassLoader(param, cl);
                ClassLoader selfLoader = FakerPatches.class.getClassLoader();

                java.util.Set<ClassLoader> allLoaders = new java.util.LinkedHashSet<>();
                allLoaders.addAll(discoveredFakerLoaders);
                allLoaders.add(runtimeLoader);
                allLoaders.add(cl);
                if (selfLoader != null)
                    allLoaders.add(selfLoader);

                for (ClassLoader loader : allLoaders) {
                    if (installTargetSignatureGuards) {
                        installTargetSignatureGuards(loader);
                    }
                    if (hookDoInit) {
                        hooked |= hookNativeDoInit(loader, forceDoInitTrue);
                    }
                    if (hookGetDex) {
                        hooked |= hookNativeGetDex(loader);
                    }
                }

                nativeHooked = nativeHooked || hooked;
                if (!hooked) {
                    XposedBridge.log(tag + ": [WARN] af_native loaded but no doInit hooks installed on any loader");
                }
            }
        });

        // Step 3: Direct fallback — try hooking now in case the library was already
        // loaded.
        XposedBridge.log(tag + ": Native bypass direct hook fallback attempt");
        boolean fallbackHooked = false;
        if (installTargetSignatureGuards)
            installTargetSignatureGuards(cl);
        if (hookDoInit)
            fallbackHooked |= hookNativeDoInit(cl, forceDoInitTrue);
        if (hookGetDex)
            fallbackHooked |= hookNativeGetDex(cl);

        ClassLoader selfLoader = FakerPatches.class.getClassLoader();
        if (selfLoader != null && selfLoader != cl) {
            if (installTargetSignatureGuards)
                installTargetSignatureGuards(selfLoader);
            if (hookDoInit)
                fallbackHooked |= hookNativeDoInit(selfLoader, forceDoInitTrue);
            if (hookGetDex)
                fallbackHooked |= hookNativeGetDex(selfLoader);
        }
        if (fallbackHooked)
            nativeHooked = true;
    }

    /**
     * Watches for Android Faker's classes being loaded and saves their
     * classloaders.
     * Does NOT hook doInit here — RegisterNatives in JNI_OnLoad would overwrite it.
     */
    private void installClassLoadWatcher(final ClassLoader cl, final boolean installTargetSignatureGuards) {
        if (classLoadWatcherInstalled)
            return;
        classLoadWatcherInstalled = true;

        XposedBridge.hookAllMethods(ClassLoader.class, "loadClass", new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                if (param.args == null || param.args.length == 0 || !(param.args[0] instanceof String))
                    return;
                String className = (String) param.args[0];
                if (!NATIVE_CLASS.equals(className) && !MODULE_MAIN_CLASS.equals(className))
                    return;

                Object loadedClass = param.getResult();
                if (!(loadedClass instanceof Class<?>))
                    return;

                ClassLoader loader = ((Class<?>) loadedClass).getClassLoader();
                if (loader != null && discoveredFakerLoaders.add(loader)) {
                    XposedBridge.log(tag + ": [DISCOVERY] Found " + className + " on classloader " +
                            loader.getClass().getSimpleName() + "@"
                            + Integer.toHexString(System.identityHashCode(loader)));
                }
            }
        });
    }

    void installDexKitPatches(DexKitBridge bridge, ClassLoader cl) {
        hookIsVip(bridge, cl);
        hookVipStatusAndDueDate(bridge, cl);
        hookRandomizeVipParam(bridge, cl);
        hookApplyModelVipParam(bridge, cl);
        hookHookStateIsVipUser(bridge, cl);
        hookProfileStateIsVipUser(bridge, cl);
        hookUserInfo(bridge, cl);
        hookSignatureVerificationDirectly(cl);
    }

    private boolean hookNativeDoInit(ClassLoader cl, boolean forceTrue) {
        try {
            XposedHelpers.findAndHookMethod(NATIVE_CLASS, cl, "doInit", String.class,
                    XC_MethodReplacement.returnConstant(true));
            XposedBridge.log(tag + ": [OK] Native.doInit -> true");
            return true;
        } catch (Throwable t) {
            // Expected to fail on classloaders that don't have the Native class
            return false;
        }
    }

    private boolean hookNativeGetDex(ClassLoader cl) {
        try {
            XposedHelpers.findAndHookMethod(NATIVE_CLASS, cl, "getDex",
                    XC_MethodReplacement.returnConstant(new byte[0]));
            XposedBridge.log(tag + ": [OK] Native.getDex -> empty bytes");
            return true;
        } catch (Throwable t) {
            // Expected to fail on classloaders that don't have the Native class
            return false;
        }
    }

    private void installTargetSignatureGuards(ClassLoader cl) {

        try {
            XposedHelpers.findAndHookMethod(
                    SIGNATURE_VALIDATOR_CLASS,
                    cl,
                    "m6229d",
                    android.content.Context.class,
                    XC_MethodReplacement.returnConstant(true));
            XposedBridge.log(tag + ": [OK] ep5.m6229d(Context) -> true (signature validator bypass)");
        } catch (Throwable t) {
            XposedBridge.log(tag + ": [FAIL] Signature validator hook failed: " + t.getMessage());
        }

        try {
            XposedHelpers.findAndHookMethod(
                    MODULE_MAIN_CLASS,
                    cl,
                    "getFlag",
                    android.content.Context.class,
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            String flag = param.getResult() instanceof String ? (String) param.getResult() : null;
                            if (!isLikelySha256Hex(flag)) {
                                param.setResult(FALLBACK_SIGNATURE_HASH);
                                XposedBridge.log(tag + ": [OK] ModuleMain.getFlag(Context) -> fallback hash");
                            }
                        }
                    });
            XposedBridge.log(tag + ": [OK] ModuleMain.getFlag sanitizer installed");
        } catch (Throwable t) {
            XposedBridge.log(tag + ": [FAIL] ModuleMain.getFlag hook failed: " + t.getMessage());
        }
    }

    private static int getLoaderKey(ClassLoader cl) {
        return cl == null ? 0 : System.identityHashCode(cl);
    }

    private static ClassLoader resolveRuntimeCallerClassLoader(XC_MethodHook.MethodHookParam param,
            ClassLoader fallback) {
        if (param.args != null && param.args.length > 0) {
            Object loaderArg = param.args[0];
            if (loaderArg instanceof ClassLoader) {
                return (ClassLoader) loaderArg;
            }
            if (loaderArg instanceof Class<?>) {
                ClassLoader classLoader = ((Class<?>) loaderArg).getClassLoader();
                if (classLoader != null) {
                    return classLoader;
                }
            }
        }
        return fallback;
    }

    private static boolean isLikelySha256Hex(String value) {
        if (value == null || value.length() != 64) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean isDigit = c >= '0' && c <= '9';
            boolean isLowerHex = c >= 'a' && c <= 'f';
            boolean isUpperHex = c >= 'A' && c <= 'F';
            if (!isDigit && !isLowerHex && !isUpperHex) {
                return false;
            }
        }
        return true;
    }

    private void hookIsVip(DexKitBridge bridge, ClassLoader cl) {
        try {
            java.util.List<MethodData> list = bridge.findMethod(FindMethod.create()
                    .matcher(MethodMatcher.create()
                            .returnType("boolean")
                            .paramCount(0)
                            .declaredClass(ClassMatcher.create()
                                    .fields(FieldsMatcher.create()
                                            .add(FieldMatcher.create().type("java.lang.String"))
                                            .add(FieldMatcher.create().type("java.util.List"))
                                            .count(2) // Exact match for ms6 fields
                                    ))));
            boolean hooked = false;
            for (MethodData md : list) {
                Method method = md.getMethodInstance(cl);
                if (method != null) {
                    XposedBridge.hookMethod(method, XC_MethodReplacement.returnConstant(true));
                    XposedBridge
                            .log(tag + ": [OK] " + md.getClassName() + "." + md.getMethodName() + "() -> true (isVip)");
                    hooked = true;
                }
            }
            if (!hooked)
                XposedBridge.log(tag + ": [FAIL] isVip hooked 0 matches out of " + list.size());
        } catch (Throwable t) {
            XposedBridge.log(tag + ": [FAIL] isVip: " + t.getMessage());
        }
    }

    private void hookVipStatusAndDueDate(DexKitBridge bridge, ClassLoader cl) {
        try {
            java.util.List<ClassData> list = bridge.findClass(FindClass.create()
                    .matcher(ClassMatcher.create()
                            .fields(FieldsMatcher.create()
                                    .add(FieldMatcher.create().type("java.lang.String"))
                                    .add(FieldMatcher.create().type("java.lang.String"))
                                    .add(FieldMatcher.create().type("boolean"))
                                    .add(FieldMatcher.create().type("int"))
                                    .add(FieldMatcher.create().type("long"))
                                    .count(5) // Exact match for ms6$a fields
                            )));
            for (ClassData cd : list) {
                Class<?> clazz = cd.getInstance(cl);
                for (Method m : clazz.getDeclaredMethods()) {
                    if (m.getReturnType() == int.class && m.getParameterCount() == 0
                            && !m.getName().equals("hashCode")) {
                        XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(1));
                        XposedBridge.log(tag + ": [OK] " + cd.getName() + "." + m.getName() + "() -> 1 (vipStatus)");
                    } else if (m.getReturnType() == long.class && m.getParameterCount() == 0) {
                        XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(FAR_FUTURE_EPOCH_SECONDS));
                        XposedBridge
                                .log(tag + ": [OK] " + cd.getName() + "." + m.getName() + "() -> 2100 (vipDueDate)");
                    }
                }
            }
        } catch (Throwable t) {
            XposedBridge.log(tag + ": [FAIL] vipStatusAndDueDate: " + t.getMessage());
        }
    }

    private void hookRandomizeVipParam(DexKitBridge bridge, ClassLoader cl) {
        try {
            java.util.List<MethodData> list = bridge.findMethod(FindMethod.create()
                    .matcher(MethodMatcher.create()
                            .returnType(HOOK_CONFIG_CLASS)
                            .paramTypes(HOOK_CONFIG_CLASS, "boolean")));
            for (MethodData md : list) {
                Method method = md.getMethodInstance(cl);
                XposedBridge.hookMethod(method, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        param.args[1] = true;
                    }
                });
                XposedBridge.log(tag + ": [OK] " + md.getClassName() + "." + md.getMethodName()
                        + "() -> isVipUser forced true (randomize)");
            }
        } catch (Throwable t) {
            XposedBridge.log(tag + ": [FAIL] randomize: " + t.getMessage());
        }
    }

    private void hookApplyModelVipParam(DexKitBridge bridge, ClassLoader cl) {
        try {
            java.util.List<MethodData> list = bridge.findMethod(FindMethod.create()
                    .matcher(MethodMatcher.create()
                            .returnType(HOOK_CONFIG_CLASS)
                            .paramCount(4)));
            for (MethodData md : list) {
                Method m = md.getMethodInstance(cl);
                Class<?>[] pTypes = m.getParameterTypes();
                // Ensure the signature matches (HookConfig, Model, String, boolean)
                if (pTypes[0].getName().equals(HOOK_CONFIG_CLASS) && pTypes[2] == String.class
                        && pTypes[3] == boolean.class) {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            param.args[3] = true;
                        }
                    });
                    XposedBridge.log(tag + ": [OK] " + md.getClassName() + "." + md.getMethodName()
                            + "() -> isVipUser forced true (applyModel)");
                }
            }
        } catch (Throwable t) {
            XposedBridge.log(tag + ": [FAIL] applyModel: " + t.getMessage());
        }
    }

    private void hookHookStateIsVipUser(DexKitBridge bridge, ClassLoader cl) {
        try {
            java.util.List<ClassData> list = bridge.findClass(FindClass.create()
                    .matcher(ClassMatcher.create()
                            .usingStrings("isVipUser", "hookData", "simSlotCount", "exportDialogVisible")));
            boolean hooked = false;
            for (ClassData cd : list) {
                Class<?> clazz = cd.getInstance(cl);
                for (Method m : clazz.getDeclaredMethods()) {
                    if (m.getReturnType() == java.lang.Boolean.class && m.getParameterCount() == 0) {
                        XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(Boolean.TRUE));
                        XposedBridge.log(tag + ": [OK] " + cd.getName() + "." + m.getName()
                                + "() -> TRUE (HookState.isVipUser)");
                        hooked = true;
                    }
                }
            }
            if (!hooked)
                XposedBridge.log(tag + ": [FAIL] HookState.isVipUser: 0 matches");
        } catch (Throwable t) {
            XposedBridge.log(tag + ": [FAIL] HookState.isVipUser: " + t.getMessage());
        }
    }

    private void hookProfileStateIsVipUser(DexKitBridge bridge, ClassLoader cl) {
        try {
            // Find class exactly with these field types to completely bypass string
            // obfuscation
            java.util.List<ClassData> list = bridge.findClass(FindClass.create()
                    .matcher(ClassMatcher.create()
                            .fields(FieldsMatcher.create()
                                    .add(FieldMatcher.create().type("java.util.Set"))
                                    .add(FieldMatcher.create().type("java.util.Map"))
                                    .add(FieldMatcher.create().type("java.lang.String"))
                                    .add(FieldMatcher.create().type("boolean"))
                                    .add(FieldMatcher.create().type("java.lang.Boolean"))
                                    .count(6) // 6 fields total in ProfileState (fr4)
                            )));
            boolean hooked = false;
            for (ClassData cd : list) {
                Class<?> clazz = cd.getInstance(cl);
                for (Method m : clazz.getDeclaredMethods()) {
                    if (m.getReturnType() == java.lang.Boolean.class && m.getParameterCount() == 0) {
                        XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(Boolean.TRUE));
                        XposedBridge.log(tag + ": [OK] " + cd.getName() + "." + m.getName()
                                + "() -> TRUE (ProfileState.isVipUser)");
                        hooked = true;
                    }
                }
            }
            if (!hooked)
                XposedBridge.log(tag + ": [FAIL] ProfileState.isVipUser hooked 0 matches");
        } catch (Throwable t) {
            XposedBridge.log(tag + ": [FAIL] ProfileState.isVipUser: " + t.getMessage());
        }
    }

    private void hookUserInfo(DexKitBridge bridge, ClassLoader cl) {
        try {
            java.util.List<ClassData> list = bridge.findClass(FindClass.create()
                    .matcher(ClassMatcher.create()
                            .fields(FieldsMatcher.create()
                                    .add(FieldMatcher.create().type("java.lang.String"))
                                    .add(FieldMatcher.create().type("int"))
                                    .add(FieldMatcher.create().type("long"))
                                    .add(FieldMatcher.create().type("boolean"))
                                    .add(FieldMatcher.create().type("android.os.Parcelable$Creator")))));
            boolean hooked = false;
            for (ClassData cd : list) {
                Class<?> clazz = cd.getInstance(cl);
                // Hook getters just in case UI relies on them
                for (Method m : clazz.getDeclaredMethods()) {
                    if (m.getReturnType() == int.class && m.getParameterCount() == 0
                            && !m.getName().equals("describeContents") && !m.getName().equals("hashCode")) {
                        XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(1));
                        XposedBridge.log(
                                tag + ": [OK] " + cd.getName() + "." + m.getName() + "() -> 1 (UserInfo vipStatus)");
                        hooked = true;
                    } else if (m.getReturnType() == long.class && m.getParameterCount() == 0) {
                        XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(FAR_FUTURE_EPOCH_SECONDS));
                        XposedBridge.log(
                                tag + ": [OK] " + cd.getName() + "." + m.getName() + "() -> 2100 (UserInfo dueDate)");
                    }
                }

                // CRITICAL IPC BYPASS: Override constructor arguments so the actual heap fields
                // are 1!
                // This guarantees writeToParcel() sends the correct data over Binder to Target
                // Apps.
                for (java.lang.reflect.Constructor<?> c : clazz.getDeclaredConstructors()) {
                    if (c.getParameterCount() == 6) {
                        XposedBridge.hookMethod(c, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) {
                                if (param.args.length >= 4) {
                                    param.args[2] = 1; // int vipStatus
                                    param.args[3] = FAR_FUTURE_EPOCH_SECONDS; // long dueDate
                                }
                            }
                        });
                        XposedBridge.log(tag + ": [OK] " + cd.getName() + " Constructor args hijacked for Binder IPC");
                        hooked = true;
                    }
                }
            }
            if (!hooked)
                XposedBridge.log(tag + ": [FAIL] UserInfo hooked 0 matches");
        } catch (Throwable t) {
            XposedBridge.log(tag + ": [FAIL] UserInfo: " + t.getMessage());
        }
    }

    private void hookSignatureVerificationDirectly(ClassLoader cl) {
        try {
            // Backup generic Android signature bypass instead of relying on app's
            // string-obfuscated verify method
            XposedHelpers.findAndHookMethod(
                    "android.app.ApplicationPackageManager", cl, "getPackageInfo",
                    String.class, int.class,
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            android.content.pm.PackageInfo info = (android.content.pm.PackageInfo) param.getResult();
                            if (info != null && info.signatures != null && info.signatures.length > 0) {
                                // Since we already bypass Anti-tamper native init, let's leave this blank
                                // unless needed
                                // Natively doing true to doInit bypasses the app's internal check anyway
                            }
                        }
                    });
        } catch (Throwable t) {
            XposedBridge.log(tag + ": [FAIL] getPackageInfo signature fallback hook failed: " + t.getMessage());
        }
    }
}
