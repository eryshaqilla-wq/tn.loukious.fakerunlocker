package tn.loukious.fakerunlocker;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.Signature;
import android.util.Log;

import org.luckypray.dexkit.DexKitBridge;
import org.luckypray.dexkit.query.FindClass;
import org.luckypray.dexkit.query.FindMethod;
import org.luckypray.dexkit.query.matchers.ClassMatcher;
import org.luckypray.dexkit.query.matchers.FieldMatcher;
import org.luckypray.dexkit.query.matchers.FieldsMatcher;
import org.luckypray.dexkit.query.matchers.MethodMatcher;
import org.luckypray.dexkit.result.ClassData;
import org.luckypray.dexkit.result.MethodData;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.Executable;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Scanner;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import io.github.libxposed.api.XposedInterface;
import io.github.libxposed.api.XposedModule;

/**
 * API-101 hooks for Android Faker v2.0.0-beta-9-6.
 */
final class FakerPatches {

    private static final String FAKER_PACKAGE = "com.android1500.androidfaker";
    private static final String NATIVE_CLASS = "com.androidfaker.core.util.Native";
    private static final String MODULE_MAIN_CLASS =
            "com.android1500.androidfaker.data.loader.ModuleMain";

    /*
     * These are root-package names in the DEX. JADX displays them under the
     * synthetic "p000" package, but that prefix is not part of the descriptor.
     */
    private static final String USER_STATE_CLASS = "wg6";
    private static final String ACCOUNT_CLASS = "wg6$OooO00o";
    private static final String SIGNATURE_VERIFIER_CLASS = "uf5";

    private static final String ACCOUNT_SUMMARY_CLASS =
            "com.androidfaker.ui.platform.component.account.model.AccountSummary";
    private static final String HOOK_STATE_CLASS =
            "com.android1500.androidfaker.ui.platform.feature.hook.HookState";
    private static final String PROFILE_STATE_CLASS =
            "com.android1500.androidfaker.ui.platform.feature.profile.ProfileState";

    private static final String DEX_CACHE_PATH = "/data/local/tmp/faker_spoofing_dex.bin";
    private static final int EXPECTED_DEX_SIZE = 46416;
    private static final String EXPECTED_DEX_SHA256 =
            "6779812ebebaa4dcc79099a74dd3b2793d098541af0822551264a509d33befa1";
    private static final long FAR_FUTURE_EPOCH_SECONDS = 4102444800L;

    private final XposedModule module;
    private final String tag;
    private final Set<String> installedHooks = ConcurrentHashMap.newKeySet();
    private final Set<ClassLoader> discoveredFakerLoaders =
            Collections.synchronizedSet(new LinkedHashSet<ClassLoader>());
    private final Set<ClassLoader> nativeHookingLoaders = ConcurrentHashMap.newKeySet();

    private volatile boolean classLoadWatcherInstalled;
    private volatile boolean targetNativeMode;
    private volatile boolean afNativeLoaded;
    private volatile String targetNativeLibraryDir;
    private volatile byte[] extractedDex;

    FakerPatches(XposedModule module, String tag) {
        this.module = module;
        this.tag = tag;
    }

    /**
     * The Faker UI app is allowed to load the library. Its Java native methods
     * are intercepted immediately after RegisterNatives has completed.
     */
    void installUiAppNativeBypass(ClassLoader classLoader) {
        targetNativeMode = false;
        installClassLoadWatcher(classLoader);

        hookAllNamedMethods(Runtime.class, "loadLibrary0", "Runtime.loadLibrary0 after-load",
                new XposedInterface.Hooker() {
                    @Override
                    public Object intercept(XposedInterface.Chain chain) throws Throwable {
                        Object result = chain.proceed();
                        if (!isAfNativeLoad(chain.getArgs())) {
                            return result;
                        }

                        afNativeLoaded = true;
                        info("[EVENT] af_native loaded; installing hooks after RegisterNatives");
                        for (ClassLoader loader : collectCandidateLoaders(chain.getArgs(), classLoader)) {
                            installUiNativeMethods(loader);
                        }
                        return result;
                    }
                });
    }

    /**
     * Target processes must not execute the beta-9-6 watchdog. The native
     * library load is blocked, then the two Java native entrypoints are served
     * by Xposed when the Faker module loads their declaring class.
     */
    void installTargetAppNativeStability(ClassLoader classLoader, String nativeLibraryDir) {
        targetNativeMode = true;
        targetNativeLibraryDir = nativeLibraryDir;
        info("Installing target-app native stability hooks");

        hookAllNamedMethods(Runtime.class, "loadLibrary0", "Runtime.loadLibrary0 blocker",
                new XposedInterface.Hooker() {
                    @Override
                    public Object intercept(XposedInterface.Chain chain) throws Throwable {
                        if (isAfNativeLoad(chain.getArgs())) {
                            info("[BLOCKED] System.loadLibrary(\"af_native\")");
                            /*
                             * loadLibrary0 carries the real caller Class/ClassLoader.
                             * This is the deterministic AF module loader; do not rely
                             * solely on a later ClassLoader.loadClass callback.
                             */
                            for (ClassLoader loader
                                    : collectCandidateLoaders(
                                    chain.getArgs(), classLoader)) {
                                installTargetNativeMethods(loader);
                            }
                            return null;
                        }
                        return chain.proceed();
                    }
                });

        installClassLoadWatcher(classLoader);
        installTargetNativeMethods(classLoader);
    }

    /**
     * Extracts the spoofing DEX in the Faker app while it still has direct
     * access to its own APK. The stamp invalidates the cache after an update.
     */
    void cacheDecryptedDex(String fakerApkPath) {
        try {
            File apkFile = new File(fakerApkPath);
            long apkStamp = apkFile.lastModified();
            File cacheFile = new File(DEX_CACHE_PATH);
            File stampFile = new File(DEX_CACHE_PATH + ".stamp");

            if (stampFile.isFile()
                    && String.valueOf(apkStamp).equals(readTextFile(stampFile))
                    && readValidDex(cacheFile) != null) {
                info("DEX cache is up-to-date");
                return;
            }

            File cacheParent = cacheFile.getParentFile();
            boolean cacheWritable = cacheFile.isFile()
                    ? cacheFile.canWrite()
                    : cacheParent != null && cacheParent.canWrite();
            if (!cacheWritable) {
                info("Shared DEX cache is not writable; target apps will extract "
                        + "from the Faker module classloader");
                return;
            }

            byte[] dex = DexExtractor.extractFromApk(fakerApkPath);
            if (!isCompatibleDex(dex)) {
                warn("Could not extract a valid DEX for caching");
                return;
            }

            writeWorldReadable(cacheFile, dex);
            writeWorldReadable(stampFile,
                    String.valueOf(apkStamp).getBytes(StandardCharsets.UTF_8));
            info("[OK] Cached beta-9-6 DEX: " + dex.length + " bytes");
        } catch (Throwable throwable) {
            warn("DEX cache write failed", throwable);
        }
    }

    /**
     * Installs exact beta-9-6 hooks first and uses DexKit only as a structural
     * fallback. The stale beta-9-5 HookConfig boolean hooks are deliberately
     * gone: that parameter now controls fingerprint randomization, not VIP.
     */
    boolean installDirectPatches(ClassLoader classLoader) {
        boolean userState = hookUserStateDirect(classLoader);
        boolean account = hookAccountDirect(classLoader);
        boolean accountSummary = hookAccountSummaryDirect(classLoader);
        boolean hookState = hookHookStateDirect(classLoader);
        boolean profileState = hookProfileStateDirect(classLoader);
        boolean signature = hookSignatureVerifierDirect(classLoader);
        installRemoteRandomizeHook(classLoader);
        return userState
                && account
                && accountSummary
                && hookState
                && profileState
                && signature;
    }

    void installDexKitPatches(DexKitBridge bridge, ClassLoader classLoader) {
        boolean userState = hookUserStateDirect(classLoader);
        boolean account = hookAccountDirect(classLoader);
        boolean accountSummary = hookAccountSummaryDirect(classLoader);
        boolean hookState = hookHookStateDirect(classLoader);
        boolean profileState = hookProfileStateDirect(classLoader);
        boolean signature = hookSignatureVerifierDirect(classLoader);
        installRemoteRandomizeHook(classLoader);

        if (!userState) {
            hookUserStateFallback(bridge, classLoader);
        }
        if (!account) {
            hookAccountFallback(bridge, classLoader);
        }
        if (!accountSummary) {
            hookAccountSummaryFallback(bridge, classLoader);
        }
        if (!hookState) {
            hookHookStateFallback(bridge, classLoader);
        }
        if (!profileState) {
            hookProfileStateFallback(bridge, classLoader);
        }
        if (!signature) {
            hookSignatureVerifierFallback(bridge, classLoader);
        }
    }

    private void installClassLoadWatcher(final ClassLoader fallbackLoader) {
        if (classLoadWatcherInstalled) {
            return;
        }
        classLoadWatcherInstalled = true;

        hookAllNamedMethods(ClassLoader.class, "loadClass", "ClassLoader.loadClass watcher",
                new XposedInterface.Hooker() {
                    @Override
                    public Object intercept(XposedInterface.Chain chain) throws Throwable {
                        Object result = chain.proceed();
                        if (!(result instanceof Class<?> loadedClass)
                                || chain.getArgs().isEmpty()
                                || !(chain.getArg(0) instanceof String className)
                                || (!NATIVE_CLASS.equals(className)
                                && !MODULE_MAIN_CLASS.equals(className))) {
                            return result;
                        }

                        ClassLoader loader = loadedClass.getClassLoader();
                        if (loader == null) {
                            loader = fallbackLoader;
                        }
                        if (loader != null && discoveredFakerLoaders.add(loader)) {
                            info("[DISCOVERY] " + className + " on " + describeLoader(loader));
                        }

                        if (NATIVE_CLASS.equals(className)) {
                            if (targetNativeMode) {
                                installTargetNativeMethods(loader);
                            } else if (afNativeLoaded) {
                                installUiNativeMethods(loader);
                            }
                        }
                        return result;
                    }
                });
    }

    private Set<ClassLoader> collectCandidateLoaders(
            List<Object> runtimeArgs, ClassLoader fallbackLoader) {
        LinkedHashSet<ClassLoader> loaders = new LinkedHashSet<>();
        synchronized (discoveredFakerLoaders) {
            loaders.addAll(discoveredFakerLoaders);
        }
        for (Object argument : runtimeArgs) {
            if (argument instanceof ClassLoader loader) {
                loaders.add(loader);
            } else if (argument instanceof Class<?> clazz && clazz.getClassLoader() != null) {
                loaders.add(clazz.getClassLoader());
            }
        }
        if (fallbackLoader != null) {
            loaders.add(fallbackLoader);
        }
        ClassLoader ownLoader = FakerPatches.class.getClassLoader();
        if (ownLoader != null) {
            loaders.add(ownLoader);
        }
        return loaders;
    }

    private void installUiNativeMethods(ClassLoader loader) {
        if (loader == null || !nativeHookingLoaders.add(loader)) {
            return;
        }
        try {
            hookNativeDoInit(loader);
            hookNativeGetDex(loader, new byte[0], "Native.getDex UI bypass");
        } finally {
            nativeHookingLoaders.remove(loader);
        }
    }

    private void installTargetNativeMethods(ClassLoader loader) {
        if (loader == null || !nativeHookingLoaders.add(loader)) {
            return;
        }
        try {
            hookNativeDoInit(loader);
            byte[] dex = getOrExtractDex(loader);
            if (isCompatibleDex(dex)) {
                hookNativeGetDex(loader, dex, "Native.getDex extracted payload");
            } else {
                warn("Native.getDex was not hooked because no valid DEX was available");
            }
        } finally {
            nativeHookingLoaders.remove(loader);
        }
    }

    private boolean hookNativeDoInit(ClassLoader loader) {
        try {
            Class<?> nativeClass = Class.forName(NATIVE_CLASS, false, loader);
            Method method = nativeClass.getDeclaredMethod("doInit", String.class);
            return hookConstant(method, Boolean.TRUE, "Native.doInit -> true");
        } catch (Throwable ignored) {
            return false;
        }
    }

    private boolean hookNativeGetDex(
            ClassLoader loader, final byte[] payload, String description) {
        try {
            Class<?> nativeClass = Class.forName(NATIVE_CLASS, false, loader);
            Method method = nativeClass.getDeclaredMethod("getDex");
            return hookOnce(method, description, new XposedInterface.Hooker() {
                @Override
                public Object intercept(XposedInterface.Chain chain) {
                    return payload.clone();
                }
            });
        } catch (Throwable ignored) {
            return false;
        }
    }

    private byte[] getOrExtractDex(ClassLoader fakerClassLoader) {
        byte[] cachedResult = extractedDex;
        if (cachedResult != null) {
            return cachedResult;
        }

        synchronized (this) {
            if (extractedDex != null) {
                return extractedDex;
            }
            extractedDex = extractDexPayload(targetNativeLibraryDir, fakerClassLoader);
            return extractedDex;
        }
    }

    /**
     * DEX source priority:
     * Faker module classloader, fresh cache, native-library directory, package
     * manager, stale cache. The classloader path comes first so a beta-9-5
     * cache cannot survive unnoticed after upgrading to beta-9-6.
     */
    private byte[] extractDexPayload(
            String nativeLibraryDir, ClassLoader fakerClassLoader) {
        boolean cacheIsFresh = true;
        File cacheFile = new File(DEX_CACHE_PATH);
        File stampFile = new File(DEX_CACHE_PATH + ".stamp");

        try {
            ApplicationInfo fakerInfo = getFakerApplicationInfo();
            if (fakerInfo != null && fakerInfo.sourceDir != null && stampFile.isFile()) {
                long apkStamp = new File(fakerInfo.sourceDir).lastModified();
                cacheIsFresh = String.valueOf(apkStamp).equals(readTextFile(stampFile));
                if (!cacheIsFresh) {
                    info("DEX cache stamp changed after the Faker update");
                }
            }
        } catch (Throwable ignored) {
            // Package visibility can block this check. In that case, trust the cache.
        }

        /*
         * In a target process, Android package-visibility filtering may hide the
         * Faker package. Its libxposed module classloader still contains the real
         * Faker APK path, so prefer that path over any potentially stale cache.
         */
        byte[] loaderDex = extractDexFromClassLoader(fakerClassLoader);
        if (loaderDex != null) {
            info("[OK] DEX from Faker module classloader: "
                    + loaderDex.length + " bytes");
            updateCache(loaderDex);
            return loaderDex;
        }

        if (cacheIsFresh) {
            byte[] dex = readValidDex(cacheFile);
            if (dex != null) {
                info("[OK] DEX from cache: " + dex.length + " bytes");
                return dex;
            }
        }

        try {
            byte[] dex = DexExtractor.extract(nativeLibraryDir);
            if (isCompatibleDex(dex)) {
                info("[OK] DEX from native library directory: " + dex.length + " bytes");
                updateCache(dex);
                return dex;
            }
        } catch (Throwable ignored) {
        }

        try {
            ApplicationInfo fakerInfo = getFakerApplicationInfo();
            if (fakerInfo != null
                    && fakerInfo.nativeLibraryDir != null
                    && !fakerInfo.nativeLibraryDir.equals(nativeLibraryDir)) {
                byte[] dex = DexExtractor.extract(fakerInfo.nativeLibraryDir);
                if (isCompatibleDex(dex)) {
                    info("[OK] DEX from Faker library directory: " + dex.length + " bytes");
                    updateCache(dex);
                    return dex;
                }
            }
        } catch (Throwable ignored) {
        }

        try {
            ApplicationInfo fakerInfo = getFakerApplicationInfo();
            if (fakerInfo != null && fakerInfo.sourceDir != null) {
                byte[] dex = DexExtractor.extractFromApk(fakerInfo.sourceDir);
                if (isCompatibleDex(dex)) {
                    info("[OK] DEX from Faker APK: " + dex.length + " bytes");
                    updateCache(dex);
                    return dex;
                }
            }
        } catch (Throwable ignored) {
        }

        if (!cacheIsFresh) {
            byte[] dex = readValidDex(cacheFile);
            if (dex != null) {
                warn("Using stale DEX cache: " + dex.length + " bytes");
                return dex;
            }
        }

        warn("All DEX extraction strategies failed");
        return null;
    }

    private byte[] extractDexFromClassLoader(ClassLoader classLoader) {
        for (String path : findClassLoaderPaths(classLoader)) {
            try {
                File file = new File(path);
                byte[] dex = file.isDirectory()
                        ? DexExtractor.extract(file.getAbsolutePath())
                        : DexExtractor.extractFromApk(file.getAbsolutePath());
                if (isCompatibleDex(dex)) {
                    return dex;
                }
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    /**
     * Reads BaseDexClassLoader's path list when possible and falls back to its
     * stable diagnostic string. This is deliberately best-effort because field
     * names vary slightly between Android releases.
     */
    private static Set<String> findClassLoaderPaths(ClassLoader classLoader) {
        LinkedHashSet<String> paths = new LinkedHashSet<>();
        ClassLoader current = classLoader;
        for (int depth = 0; current != null && depth < 8; depth++) {
            try {
                Object pathList = readNamedField(current, "pathList");
                Object dexElements = readNamedField(pathList, "dexElements");
                if (dexElements instanceof Object[] elements) {
                    for (Object element : elements) {
                        addPathValue(paths, readNamedField(element, "path"));
                        addPathValue(paths, readNamedField(element, "zip"));
                        Object dexFile = readNamedField(element, "dexFile");
                        if (dexFile != null) {
                            try {
                                addPathValue(paths,
                                        dexFile.getClass().getMethod("getName").invoke(dexFile));
                            } catch (Throwable ignored) {
                            }
                        }
                    }
                }
            } catch (Throwable ignored) {
            }

            String description = String.valueOf(current);
            int searchFrom = 0;
            while (searchFrom < description.length()) {
                int end = description.indexOf(".apk", searchFrom);
                if (end < 0) {
                    break;
                }
                end += 4;
                int start = description.lastIndexOf('"', end - 1);
                if (start < 0) {
                    start = description.lastIndexOf('[', end - 1);
                }
                if (start >= 0 && start + 1 < end) {
                    String candidate = description.substring(start + 1, end);
                    int prefix = candidate.lastIndexOf("zip file ");
                    if (prefix >= 0) {
                        candidate = candidate.substring(prefix + "zip file ".length());
                    }
                    paths.add(candidate);
                }
                searchFrom = end;
            }
            current = current.getParent();
        }
        return paths;
    }

    private static Object readNamedField(Object instance, String fieldName) {
        if (instance == null) {
            return null;
        }
        for (Class<?> type = instance.getClass(); type != null; type = type.getSuperclass()) {
            try {
                Field field = type.getDeclaredField(fieldName);
                field.setAccessible(true);
                return field.get(instance);
            } catch (NoSuchFieldException ignored) {
            } catch (Throwable ignored) {
                return null;
            }
        }
        return null;
    }

    private static void addPathValue(Set<String> paths, Object value) {
        if (value instanceof File file) {
            paths.add(file.getAbsolutePath());
        } else if (value instanceof String text && !text.isEmpty()) {
            paths.add(text);
        }
    }

    private boolean hookUserStateDirect(ClassLoader classLoader) {
        try {
            Class<?> clazz = Class.forName(USER_STATE_CLASS, false, classLoader);
            Method method = clazz.getDeclaredMethod("OooO0O0");
            return method.getReturnType() == boolean.class
                    && method.getParameterCount() == 0
                    && hookConstant(method, Boolean.TRUE, "wg6.isVip -> true");
        } catch (Throwable throwable) {
            warn("Direct wg6 hook unavailable; trying DexKit");
            return false;
        }
    }

    private void hookUserStateFallback(DexKitBridge bridge, ClassLoader classLoader) {
        try {
            List<MethodData> matches = bridge.findMethod(FindMethod.create()
                    .matcher(MethodMatcher.create()
                            .returnType("boolean")
                            .paramCount(0)
                            .declaredClass(ClassMatcher.create()
                                    .fields(FieldsMatcher.create()
                                            .add(FieldMatcher.create()
                                                    .type("java.lang.String"))
                                            .add(FieldMatcher.create()
                                                    .type("java.util.ArrayList"))
                                            .count(2)))));
            int hooked = 0;
            for (MethodData match : matches) {
                Method method = match.getMethodInstance(classLoader);
                if (method != null
                        && hookConstant(method, Boolean.TRUE,
                        match.getClassName() + ".isVip -> true")) {
                    hooked++;
                }
            }
            logMatchCount("UserState fallback", hooked, matches.size());
        } catch (Throwable throwable) {
            warn("UserState DexKit fallback failed", throwable);
        }
    }

    private boolean hookAccountDirect(ClassLoader classLoader) {
        try {
            return patchAccountClass(Class.forName(ACCOUNT_CLASS, false, classLoader));
        } catch (Throwable throwable) {
            warn("Direct wg6 account hook unavailable; trying DexKit");
            return false;
        }
    }

    private boolean patchAccountClass(Class<?> clazz) {
        boolean hooked = false;
        for (Constructor<?> constructor : clazz.getDeclaredConstructors()) {
            Class<?>[] types = constructor.getParameterTypes();
            if (types.length != 5
                    || types[0] != String.class
                    || types[1] != int.class
                    || types[2] != String.class
                    || types[3] != boolean.class
                    || types[4] != long.class) {
                continue;
            }
            hooked |= hookOnce(constructor, clazz.getName() + " VIP constructor",
                    new XposedInterface.Hooker() {
                        @Override
                        public Object intercept(XposedInterface.Chain chain) throws Throwable {
                            Object[] args = chain.getArgs().toArray();
                            args[1] = 1;
                            args[4] = FAR_FUTURE_EPOCH_SECONDS;
                            return chain.proceed(args);
                        }
                    });
        }
        return hooked;
    }

    private void hookAccountFallback(DexKitBridge bridge, ClassLoader classLoader) {
        try {
            List<ClassData> matches = bridge.findClass(FindClass.create()
                    .matcher(ClassMatcher.create()
                            .fields(FieldsMatcher.create()
                                    .add(FieldMatcher.create().type("java.lang.String"))
                                    .add(FieldMatcher.create().type("java.lang.String"))
                                    .add(FieldMatcher.create().type("boolean"))
                                    .add(FieldMatcher.create().type("int"))
                                    .add(FieldMatcher.create().type("long"))
                                    .count(5))));
            int hooked = 0;
            for (ClassData match : matches) {
                if (patchAccountClass(match.getInstance(classLoader))) {
                    hooked++;
                }
            }
            logMatchCount("Account fallback", hooked, matches.size());
        } catch (Throwable throwable) {
            warn("Account DexKit fallback failed", throwable);
        }
    }

    private boolean hookAccountSummaryDirect(ClassLoader classLoader) {
        try {
            return patchAccountSummaryClass(
                    Class.forName(ACCOUNT_SUMMARY_CLASS, false, classLoader));
        } catch (Throwable throwable) {
            warn("Direct AccountSummary hook unavailable; trying DexKit");
            return false;
        }
    }

    private boolean patchAccountSummaryClass(Class<?> clazz) {
        boolean hooked = false;
        for (Constructor<?> constructor : clazz.getDeclaredConstructors()) {
            Class<?>[] types = constructor.getParameterTypes();
            if (types.length != 6
                    || types[0] != String.class
                    || types[1] != String.class
                    || types[2] != int.class
                    || types[3] != boolean.class
                    || types[4] != boolean.class
                    || types[5] != long.class) {
                continue;
            }
            hooked |= hookOnce(constructor, clazz.getName() + " VIP constructor",
                    new XposedInterface.Hooker() {
                        @Override
                        public Object intercept(XposedInterface.Chain chain) throws Throwable {
                            Object[] args = chain.getArgs().toArray();
                            args[2] = 1;
                            args[5] = FAR_FUTURE_EPOCH_SECONDS;
                            return chain.proceed(args);
                        }
                    });
        }
        return hooked;
    }

    private void hookAccountSummaryFallback(DexKitBridge bridge, ClassLoader classLoader) {
        try {
            List<ClassData> matches = bridge.findClass(FindClass.create()
                    .matcher(ClassMatcher.create()
                            .fields(FieldsMatcher.create()
                                    .add(FieldMatcher.create().type("java.lang.String"))
                                    .add(FieldMatcher.create().type("java.lang.String"))
                                    .add(FieldMatcher.create().type("int"))
                                    .add(FieldMatcher.create().type("long"))
                                    .add(FieldMatcher.create().type("boolean"))
                                    .add(FieldMatcher.create().type("boolean"))
                                    .add(FieldMatcher.create()
                                            .type("android.os.Parcelable$Creator")))));
            int hooked = 0;
            for (ClassData match : matches) {
                if (patchAccountSummaryClass(match.getInstance(classLoader))) {
                    hooked++;
                }
            }
            logMatchCount("AccountSummary fallback", hooked, matches.size());
        } catch (Throwable throwable) {
            warn("AccountSummary DexKit fallback failed", throwable);
        }
    }

    private boolean hookHookStateDirect(ClassLoader classLoader) {
        try {
            return patchHookStateClass(Class.forName(HOOK_STATE_CLASS, false, classLoader));
        } catch (Throwable throwable) {
            warn("Direct HookState hook unavailable; trying DexKit");
            return false;
        }
    }

    private boolean patchHookStateClass(Class<?> clazz) {
        boolean getterHooked = false;
        boolean constructorHooked = false;
        for (Method method : clazz.getDeclaredMethods()) {
            if (method.getParameterCount() == 0
                    && method.getReturnType() == Boolean.class) {
                getterHooked |= hookConstant(method, Boolean.TRUE,
                        clazz.getName() + "." + method.getName() + " -> TRUE");
            }
        }
        for (Constructor<?> constructor : clazz.getDeclaredConstructors()) {
            Class<?>[] types = constructor.getParameterTypes();
            if (types.length <= 21 || types[21] != Boolean.class) {
                continue;
            }
            constructorHooked |= hookOnce(constructor, clazz.getName() + " VIP constructor",
                    new XposedInterface.Hooker() {
                        @Override
                        public Object intercept(XposedInterface.Chain chain) throws Throwable {
                            Object[] args = chain.getArgs().toArray();
                            args[21] = Boolean.TRUE;
                            return chain.proceed(args);
                        }
                    });
        }
        return getterHooked && constructorHooked;
    }

    private void hookHookStateFallback(DexKitBridge bridge, ClassLoader classLoader) {
        try {
            List<ClassData> matches = bridge.findClass(FindClass.create()
                    .matcher(ClassMatcher.create()
                            .usingStrings("isVipUser", "hookData",
                                    "simSlotCount", "exportDialogVisible")));
            int hooked = 0;
            for (ClassData match : matches) {
                if (patchHookStateClass(match.getInstance(classLoader))) {
                    hooked++;
                }
            }
            logMatchCount("HookState fallback", hooked, matches.size());
        } catch (Throwable throwable) {
            warn("HookState DexKit fallback failed", throwable);
        }
    }

    private boolean hookProfileStateDirect(ClassLoader classLoader) {
        try {
            return patchProfileStateClass(
                    Class.forName(PROFILE_STATE_CLASS, false, classLoader));
        } catch (Throwable throwable) {
            warn("Direct ProfileState hook unavailable; trying DexKit");
            return false;
        }
    }

    private boolean patchProfileStateClass(Class<?> clazz) {
        boolean hooked = false;
        for (Constructor<?> constructor : clazz.getDeclaredConstructors()) {
            Class<?>[] types = constructor.getParameterTypes();
            if (types.length != 5
                    || !Set.class.isAssignableFrom(types[0])
                    || !List.class.isAssignableFrom(types[1])
                    || types[2] != boolean.class
                    || types[4] != Boolean.class) {
                continue;
            }
            hooked |= hookOnce(constructor, clazz.getName() + " VIP constructor",
                    new XposedInterface.Hooker() {
                        @Override
                        public Object intercept(XposedInterface.Chain chain) throws Throwable {
                            Object[] args = chain.getArgs().toArray();
                            args[4] = Boolean.TRUE;
                            return chain.proceed(args);
                        }
                    });
        }
        return hooked;
    }

    private void hookProfileStateFallback(DexKitBridge bridge, ClassLoader classLoader) {
        try {
            List<ClassData> matches = bridge.findClass(FindClass.create()
                    .matcher(ClassMatcher.create()
                            .fields(FieldsMatcher.create()
                                    .add(FieldMatcher.create().type("java.util.Set"))
                                    .add(FieldMatcher.create().type("java.util.List"))
                                    .add(FieldMatcher.create().type("boolean"))
                                    .add(FieldMatcher.create().type("java.lang.Boolean"))
                                    .count(5))));
            int hooked = 0;
            for (ClassData match : matches) {
                if (patchProfileStateClass(match.getInstance(classLoader))) {
                    hooked++;
                }
            }
            logMatchCount("ProfileState fallback", hooked, matches.size());
        } catch (Throwable throwable) {
            warn("ProfileState DexKit fallback failed", throwable);
        }
    }

    private boolean hookSignatureVerifierDirect(ClassLoader classLoader) {
        try {
            return patchSignatureVerifierClass(
                    Class.forName(SIGNATURE_VERIFIER_CLASS, false, classLoader));
        } catch (Throwable throwable) {
            warn("Direct uf5 signature hook unavailable; trying DexKit");
            return false;
        }
    }

    private boolean patchSignatureVerifierClass(Class<?> clazz) {
        boolean signatureArrayHooked = false;
        boolean appVerifierHooked = false;
        for (Method method : clazz.getDeclaredMethods()) {
            Class<?>[] parameters = method.getParameterTypes();
            if (method.getReturnType() != boolean.class || parameters.length != 1) {
                continue;
            }

            Class<?> parameter = parameters[0];
            boolean signatureArray = parameter.isArray()
                    && parameter.getComponentType() == Signature.class;
            boolean appVerifier =
                    "com.android1500.androidfaker.App".equals(parameter.getName());
            if (signatureArray || appVerifier) {
                boolean hooked = hookConstant(method, Boolean.TRUE,
                        clazz.getName() + "." + method.getName()
                                + " signature verifier -> true");
                signatureArrayHooked |= signatureArray && hooked;
                appVerifierHooked |= appVerifier && hooked;
            }
        }
        return signatureArrayHooked && appVerifierHooked;
    }

    private void hookSignatureVerifierFallback(
            DexKitBridge bridge, ClassLoader classLoader) {
        try {
            List<ClassData> matches = bridge.findClass(FindClass.create()
                    .matcher(ClassMatcher.create().usingStrings("SHA-256")));
            int hooked = 0;
            for (ClassData match : matches) {
                if (patchSignatureVerifierClass(match.getInstance(classLoader))) {
                    hooked++;
                }
            }
            logMatchCount("Signature verifier fallback", hooked, matches.size());
        } catch (Throwable throwable) {
            warn("Signature verifier DexKit fallback failed", throwable);
        }
    }

    private boolean hookConstant(Executable executable, final Object value, String description) {
        return hookOnce(executable, description, new XposedInterface.Hooker() {
            @Override
            public Object intercept(XposedInterface.Chain chain) {
                return value;
            }
        });
    }

    private int hookAllNamedMethods(
            Class<?> clazz,
            String methodName,
            String description,
            XposedInterface.Hooker hooker) {
        int hooked = 0;
        for (Method method : clazz.getDeclaredMethods()) {
            if (methodName.equals(method.getName())
                    && hookOnce(method, description, hooker)) {
                hooked++;
            }
        }
        if (hooked == 0) {
            warn("No methods hooked for " + clazz.getName() + "." + methodName);
        }
        return hooked;
    }

    private boolean hookOnce(
            Executable executable, String description, XposedInterface.Hooker hooker) {
        String key = System.identityHashCode(executable.getDeclaringClass().getClassLoader())
                + ":" + executable.toGenericString();
        if (!installedHooks.add(key)) {
            return true;
        }
        try {
            module.hook(executable).intercept(hooker);
            info("[OK] " + description + " [" + executable.toGenericString() + "]");
            return true;
        } catch (Throwable throwable) {
            installedHooks.remove(key);
            warn("Hook failed: " + description, throwable);
            return false;
        }
    }

    private static boolean isAfNativeLoad(List<Object> args) {
        for (Object argument : args) {
            if ("af_native".equals(argument)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isDex(byte[] value) {
        return value != null
                && value.length >= 4
                && value[0] == 'd'
                && value[1] == 'e'
                && value[2] == 'x'
                && value[3] == '\n';
    }

    private static boolean isCompatibleDex(byte[] value) {
        if (!isDex(value) || value.length != EXPECTED_DEX_SIZE) {
            return false;
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value);
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte item : digest) {
                int unsigned = item & 0xff;
                if (unsigned < 0x10) {
                    hex.append('0');
                }
                hex.append(Integer.toHexString(unsigned));
            }
            return EXPECTED_DEX_SHA256.contentEquals(hex);
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static byte[] readValidDex(File file) {
        try {
            if (!file.isFile() || file.length() <= 0) {
                return null;
            }
            byte[] value = readFileBytes(file);
            return isCompatibleDex(value) ? value : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private void updateCache(byte[] dex) {
        try {
            writeWorldReadable(new File(DEX_CACHE_PATH), dex);
        } catch (Throwable ignored) {
        }
    }

    private static void writeWorldReadable(File file, byte[] value) throws IOException {
        try (FileOutputStream output = new FileOutputStream(file)) {
            output.write(value);
        }
        file.setReadable(true, false);
    }

    private static String readTextFile(File file) throws IOException {
        try (Scanner scanner = new Scanner(file, StandardCharsets.UTF_8.name())) {
            return scanner.useDelimiter("\\A").hasNext()
                    ? scanner.next().trim()
                    : "";
        }
    }

    private static byte[] readFileBytes(File file) throws IOException {
        if (file.length() > Integer.MAX_VALUE) {
            throw new IOException("File too large: " + file.length());
        }
        byte[] buffer = new byte[(int) file.length()];
        try (FileInputStream input = new FileInputStream(file)) {
            int position = 0;
            while (position < buffer.length) {
                int count = input.read(buffer, position, buffer.length - position);
                if (count < 0) {
                    break;
                }
                position += count;
            }
            return position == buffer.length ? buffer : null;
        }
    }

    private ApplicationInfo getFakerApplicationInfo() {
        try {
            Object activityThread = Class.forName("android.app.ActivityThread")
                    .getMethod("currentActivityThread")
                    .invoke(null);
            if (activityThread == null) {
                return null;
            }
            Context systemContext = (Context) activityThread.getClass()
                    .getMethod("getSystemContext")
                    .invoke(activityThread);
            if (systemContext == null) {
                return null;
            }
            return systemContext.getPackageManager()
                    .getApplicationInfo(FAKER_PACKAGE, 0);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private void logMatchCount(String description, int hooked, int matches) {
        if (hooked == 0) {
            warn(description + ": hooked 0 of " + matches + " matches");
        } else {
            info(description + ": hooked " + hooked + " of " + matches + " matches");
        }
    }

    private static String describeLoader(ClassLoader loader) {
        return loader.getClass().getSimpleName()
                + "@" + Integer.toHexString(System.identityHashCode(loader));
    }

    private void info(String message) {
        module.log(Log.INFO, tag, message);
    }

    private void warn(String message) {
        module.log(Log.WARN, tag, message);
    }

    private void warn(String message, Throwable throwable) {
        module.log(Log.WARN, tag, message, throwable);
    }

    private void installRemoteRandomizeHook(final ClassLoader classLoader) {
        if (!installedHooks.add("remote_randomize_receiver")) {
            return;
        }
        try {
            Class<?> receiverCls = Class.forName(
                    "com.android1500.androidfaker.data.logger.LoggerReceiver", false, classLoader);
            hookAllNamedMethods(receiverCls, "onReceive", "LoggerReceiver.onReceive",
                    new XposedInterface.Hooker() {
                        @Override
                        public Object intercept(XposedInterface.Chain chain) throws Throwable {
                            List<Object> args = chain.getArgs();
                            if (args != null && args.size() >= 2 && args.get(1) instanceof android.content.Intent) {
                                android.content.Intent intent = (android.content.Intent) args.get(1);
                                String action = intent.getAction();
                                if ("com.termux.AF_RANDOMIZE".equals(action)) {
                                    Object receiver = chain.getThisObject();
                                    Context ctx = (Context) args.get(0);
                                    String[] targetPkgs = intent.getStringArrayExtra("packages");
                                    handleRemoteRandomize(ctx, receiver, classLoader, targetPkgs);
                                    return null;
                                } else if ("com.termux.AF_SLOT_SWITCH".equals(action)) {
                                    Object receiver = chain.getThisObject();
                                    Context ctx = (Context) args.get(0);
                                    String fromSlot = intent.getStringExtra("from_slot");
                                    String toSlot = intent.getStringExtra("to_slot");
                                    String[] targetPkgs = intent.getStringArrayExtra("packages");
                                    boolean autoRandom = intent.getBooleanExtra("auto_randomize", true);
                                    handleSlotSwitch(ctx, receiver, classLoader, fromSlot, toSlot, targetPkgs, autoRandom);
                                    return null;
                                }
                            }
                            return chain.proceed();
                        }
                    });
            } catch (Throwable t) {
            warn("Failed to hook LoggerReceiver.onReceive", t);
        }
        installRestoreSelectionsFix(classLoader);
    }

    private void installRestoreSelectionsFix(final ClassLoader classLoader) {
        if (!installedHooks.add("restore_selections_sync_fix")) {
            return;
        }
        try {
            Class<?> vmCls = Class.forName(
                    "com.android1500.androidfaker.ui.platform.feature.hook.OooO0o", false, classLoader);
            hookAllNamedMethods(vmCls, "OooOOo0", "HookViewModel.OooOOo0",
                    new XposedInterface.Hooker() {
                        @Override
                        public Object intercept(XposedInterface.Chain chain) throws Throwable {
                            try {
                                Object vm = chain.getThisObject();
                                if (vm != null) {
                                    Field fHookRepo = vmCls.getField("OooO0oo");
                                    Field fDevRepo = vmCls.getField("OooO");
                                    Field fPkg = vmCls.getField("OooOO0O");
                                    Object hookRepo = fHookRepo.get(vm);
                                    Object devRepo = fDevRepo.get(vm);
                                    String pkg = (String) fPkg.get(vm);
                                    if (hookRepo != null && devRepo != null && pkg != null) {
                                        Object cfg = hookRepo.getClass().getMethod("get", String.class).invoke(hookRepo, pkg);
                                        if (cfg != null) {
                                            String mfg = (String) cfg.getClass().getMethod("getManufacturer").invoke(cfg);
                                            if (mfg != null && !mfg.isEmpty()) {
                                                devRepo.getClass().getMethod("OooO00o", String.class).invoke(devRepo, mfg);
                                            }
                                            String mdl = (String) cfg.getClass().getMethod("getModel").invoke(cfg);
                                            if (mdl != null && !mdl.isEmpty()) {
                                                devRepo.getClass().getMethod("OooO0oO", String.class).invoke(devRepo, mdl);
                                            }
                                        }
                                    }
                                }
                            } catch (Throwable ignored) {}
                            return chain.proceed();
                        }
                    });
        } catch (Throwable t) {
            warn("Failed to hook HookViewModel.OooOOo0", t);
        }
    }

    private static final class RandomizeResult {
        final Object cfg;
        final String summary;
        final String detail;

        RandomizeResult(Object cfg, String summary, String detail) {
            this.cfg = cfg;
            this.summary = summary;
            this.detail = detail;
        }
    }

    @SuppressWarnings("unchecked")
    private RandomizeResult randomizeSingleConfig(
            String pkg, Object cfg, ClassLoader cl,
            Object devRepo, Object simRepo,
            Class<?> devRepoCls, Class<?> simRepoCls,
            Class<?> qh2Cls, Class<?> hookConfigCls, Method copyDefault,
            java.util.Random rng) throws Throwable {
        // 1) Randomize all Device IDs using qh2
        String imei1 = (String) qh2Cls.getMethod("OooO0o0").invoke(null);
        String imei2 = (String) qh2Cls.getMethod("OooO0o0").invoke(null);
        String androidId = (String) qh2Cls.getMethod("OooO0oo", int.class).invoke(null, 16);
        String wifiMac = (String) qh2Cls.getMethod("OooOO0").invoke(null);
        String wifiSsid = "WiFi_" + qh2Cls.getMethod("OooO0oo", int.class).invoke(null, 6);
        String wifiBssid = (String) qh2Cls.getMethod("OooOO0").invoke(null);
        String btMac = (String) qh2Cls.getMethod("OooOO0").invoke(null);
        String simSub = (String) qh2Cls.getMethod("OooO0oO", int.class).invoke(null, 15);
        String simSer = (String) qh2Cls.getMethod("OooO0oO", int.class).invoke(null, 20);
        String mobNo = (String) qh2Cls.getMethod("OooO0o").invoke(null);
        String hwSer = (String) qh2Cls.getMethod("OooOO0O").invoke(null);
        String adsId = (String) qh2Cls.getMethod("OooOO0o").invoke(null);
        String drmId = (String) qh2Cls.getMethod("OooO0oo", int.class).invoke(null, 32);
        String gsfId = (String) qh2Cls.getMethod("OooO0Oo").invoke(null);
        String appSetId = (String) qh2Cls.getMethod("OooOO0o").invoke(null);
        String ipAddr = (String) qh2Cls.getMethod("OooO").invoke(null);

        Object[] argsId = buildCopyDefaultArgs(copyDefault);
        argsId[0] = cfg;
        argsId[2] = imei1;
        argsId[4] = imei2;
        argsId[6] = androidId;
        argsId[8] = wifiMac;
        argsId[10] = wifiSsid;
        argsId[12] = wifiBssid;
        argsId[14] = btMac;
        argsId[16] = simSub;
        argsId[18] = simSer;
        argsId[20] = mobNo;
        argsId[28] = hwSer;
        argsId[30] = adsId;
        argsId[32] = drmId;
        argsId[34] = gsfId;
        argsId[36] = appSetId;
        argsId[38] = ipAddr;
        argsId[60] = 1475695957;
        argsId[61] = 134217685;
        argsId[62] = null;
        cfg = copyDefault.invoke(null, argsId);

        // 2) Randomize Fingerprint / Device Model + OS using pe1 + qh2.OooO00o
        String devSummary = "";
        String fpDetail = "";
        try {
            List<?> brands = (List<?>) devRepoCls.getMethod("OooO0Oo").invoke(devRepo);
            if (brands != null && !brands.isEmpty()) {
                Object brandObj = brands.get(rng.nextInt(brands.size()));
                String brandName = (String) brandObj.getClass().getField("OooO00o").get(brandObj);
                List<?> models = (List<?>) devRepoCls.getMethod("OooO0o0", String.class).invoke(devRepo, brandName);
                if (models != null && !models.isEmpty()) {
                    Object bk3 = models.get(rng.nextInt(models.size()));
                    String modelId = (String) bk3.getClass().getField("OooO0oo").get(bk3);
                    String fallbackOs = (String) bk3.getClass().getField("OooOOOo").get(bk3);
                    String osVer = fallbackOs;
                    List<?> osList = (List<?>) devRepoCls.getMethod("OooO", String.class).invoke(devRepo, modelId);
                    if (osList != null && !osList.isEmpty()) {
                        Object vx3 = osList.get(rng.nextInt(osList.size()));
                        String v = (String) vx3.getClass().getField("OooO00o").get(vx3);
                        if (v != null && !v.isEmpty()) osVer = v;
                    }
                    Class<?> bk3Cls = Class.forName("bk3", false, cl);
                    cfg = qh2Cls.getMethod("OooO00o", hookConfigCls, bk3Cls, String.class, boolean.class)
                            .invoke(null, cfg, bk3, osVer, true);
                    String devModel = (String) bk3.getClass().getField("OooO0oo").get(bk3);
                    String realBrand = (String) bk3.getClass().getField("OooO0oO").get(bk3);
                    String devMfg = (String) bk3.getClass().getField("OooO0o").get(bk3);
                    String devFp = (String) bk3.getClass().getField("OooOOO").get(bk3);
                    String devBoard = (String) bk3.getClass().getField("OooO0Oo").get(bk3);
                    String devDevice = (String) bk3.getClass().getField("OooO0o0").get(bk3);
                    String devProduct = (String) bk3.getClass().getField("OooO0OO").get(bk3);
                    String devHw = (String) bk3.getClass().getField("OooOO0O").get(bk3);
                    String devSdk = (String) bk3.getClass().getField("OooOOo0").get(bk3);
                    devSummary = brandName + " " + devModel + " (A" + osVer + ")";
                    fpDetail = "Brand: " + realBrand + "\nModel: " + devModel
                            + "\nManufacturer: " + devMfg + "\nDevice: " + devDevice
                            + "\nProduct: " + devProduct + "\nBoard: " + devBoard
                            + "\nHardware: " + devHw + "\nOS: Android " + osVer + " (SDK " + devSdk + ")"
                            + "\nFingerprint: " + devFp;
                }
            }
        } catch (Throwable t) {
            warn("Fingerprint random step failed", t);
        }

        // 3) Randomize SIM Country + Operator using s30
        String simIso = "";
        String simDetail = "";
        try {
            List<?> countries = (List<?>) simRepoCls.getMethod("OooO0O0").invoke(simRepo);
            if (countries != null && !countries.isEmpty()) {
                String country = (String) countries.get(rng.nextInt(countries.size()));
                List<?> ops = (List<?>) simRepoCls.getMethod("OooO0oo", String.class).invoke(simRepo, country);
                if (ops != null && !ops.isEmpty()) {
                    String op = (String) ops.get(rng.nextInt(ops.size()));
                    List<?> mccs = (List<?>) simRepoCls.getMethod("OooO0Oo", String.class).invoke(simRepo, op);
                    String mcc = (mccs != null && !mccs.isEmpty()) ? (String) mccs.get(rng.nextInt(mccs.size())) : "51010";
                    String iso = (String) simRepoCls.getMethod("OooO0o0", String.class).invoke(simRepo, country);
                    if (iso == null) iso = "";
                    simIso = iso.toUpperCase(java.util.Locale.ROOT);
                    Object[] argsSim = buildCopyDefaultArgs(copyDefault);
                    argsSim[0] = cfg;
                    argsSim[22] = iso;
                    argsSim[23] = country;
                    argsSim[24] = op;
                    argsSim[25] = mcc;
                    argsSim[60] = -31457281;
                    argsSim[61] = 134217727;
                    argsSim[62] = null;
                    cfg = copyDefault.invoke(null, argsSim);
                    simDetail = "SIM Country: " + country + " (" + simIso + ")"
                            + "\nSIM Operator: " + op + " (" + mcc + ")";
                }
            }
        } catch (Throwable t) {
            warn("SIM random step failed", t);
        }

        String summary = (!devSummary.isEmpty() ? devSummary : "Device")
                + (!simIso.isEmpty() ? " · " + simIso : "");
        String detail = "[" + pkg + "]\n"
                + "IMEI1: " + imei1 + "\nIMEI2: " + imei2
                + "\nAndroid ID: " + androidId + "\nHW Serial: " + hwSer
                + "\nWiFi MAC: " + wifiMac + "\nWiFi SSID: " + wifiSsid
                + "\nWiFi BSSID: " + wifiBssid + "\nBT MAC: " + btMac
                + "\nSIM Sub: " + simSub + "\nSIM Serial: " + simSer
                + "\nMobile No: " + mobNo + "\nAds ID: " + adsId
                + "\nDRM ID: " + drmId + "\nGSF ID: " + gsfId
                + "\nApp Set ID: " + appSetId + "\nIP Addr: " + ipAddr
                + (fpDetail.isEmpty() ? "" : "\n" + fpDetail)
                + (simDetail.isEmpty() ? "" : "\n" + simDetail) + "\n";
        return new RandomizeResult(cfg, summary, detail);
    }

    @SuppressWarnings("unchecked")
    private void handleRemoteRandomize(Context context, Object koinComponent, ClassLoader cl, String[] targetPkgs) {
        try {
            Object koin = koinComponent.getClass().getMethod("getKoin").invoke(koinComponent);
            Object scopeReg = koin.getClass().getMethod("getScopeRegistry").invoke(koin);
            Object rootScope = scopeReg.getClass().getMethod("getRootScope").invoke(scopeReg);

            Class<?> jvmMapping = Class.forName("kotlin.jvm.JvmClassMappingKt", false, cl);
            Method getKClass = jvmMapping.getMethod("getKotlinClass", Class.class);
            Method scopeGet = null;
            for (Method m : rootScope.getClass().getMethods()) {
                if (m.getName().equals("get") && m.getParameterCount() == 3) {
                    scopeGet = m;
                    break;
                }
            }
            if (scopeGet == null) {
                warn("Scope.get not found");
                return;
            }

            Class<?> hookRepoCls = Class.forName("lc2", false, cl);
            Class<?> devRepoCls = Class.forName("pe1", false, cl);
            Class<?> simRepoCls = Class.forName("s30", false, cl);
            Class<?> qh2Cls = Class.forName("qh2", false, cl);
            Class<?> hookConfigCls = Class.forName("com.androidfaker.data.repository.util.HookConfig", false, cl);

            Object hookRepo = scopeGet.invoke(rootScope, getKClass.invoke(null, hookRepoCls), null, null);
            Object devRepo = scopeGet.invoke(rootScope, getKClass.invoke(null, devRepoCls), null, null);
            Object simRepo = scopeGet.invoke(rootScope, getKClass.invoke(null, simRepoCls), null, null);

            Object stateFlow = hookRepoCls.getMethod("OooO0Oo").invoke(hookRepo);
            Object mapObj = stateFlow.getClass().getMethod("getValue").invoke(stateFlow);
            if (!(mapObj instanceof java.util.Map)) {
                warn("HookRepo map is null");
                return;
            }
            java.util.Map<String, Object> cfgMap = (java.util.Map<String, Object>) mapObj;
            if (cfgMap.isEmpty()) {
                warn("HookConfig map is empty");
                return;
            }

            Method copyDefault = null;
            for (Method m : hookConfigCls.getMethods()) {
                if (m.getName().equals("copy$default")) {
                    copyDefault = m;
                    break;
                }
            }
            if (copyDefault == null) {
                warn("HookConfig.copy$default not found");
                return;
            }

            java.util.Set<String> filterPkgs = null;
            if (targetPkgs != null && targetPkgs.length > 0) {
                filterPkgs = new java.util.HashSet<>(java.util.Arrays.asList(targetPkgs));
            }

            java.util.Random rng = new java.util.Random();
            String lastSummary = "";
            String lastDetail = "";

            for (java.util.Map.Entry<String, Object> entry : cfgMap.entrySet()) {
                if (filterPkgs != null && !filterPkgs.contains(entry.getKey())) continue;
                Object cfg = entry.getValue();
                if (cfg == null) continue;

                RandomizeResult r = randomizeSingleConfig(
                        entry.getKey(), cfg, cl, devRepo, simRepo, devRepoCls, simRepoCls,
                        qh2Cls, hookConfigCls, copyDefault, rng);
                hookRepoCls.getMethod("OooO00o", hookConfigCls).invoke(hookRepo, r.cfg);
                lastSummary = r.summary;
                lastDetail = r.detail;
            }

            if (!lastSummary.isEmpty()) {
                info("AF_RANDOMIZE done: " + lastSummary);
                try {
                    File outFile = new File(context.getFilesDir(), "af_last_random.txt");
                    try (FileOutputStream fos = new FileOutputStream(outFile, false)) {
                        fos.write(lastSummary.getBytes(StandardCharsets.UTF_8));
                    }
                    File detailFile = new File(context.getFilesDir(), "af_last_random_detail.txt");
                    try (FileOutputStream fos = new FileOutputStream(detailFile, false)) {
                        fos.write(lastDetail.getBytes(StandardCharsets.UTF_8));
                    }
                } catch (Throwable ioErr) {
                    warn("Failed writing af_last_random.txt", ioErr);
                }
                android.content.Intent done = new android.content.Intent("com.termux.AF_RANDOMIZE_DONE");
                done.putExtra("summary", lastSummary);
                context.sendBroadcast(done);
            }
        } catch (Throwable t) {
            warn("handleRemoteRandomize failed", t);
        }
    }

    @SuppressWarnings("unchecked")
    private void handleSlotSwitch(
            Context context, Object koinComponent, ClassLoader cl,
            String fromSlot, String toSlot, String[] targetPkgs, boolean autoRandomize) {
        try {
            if (toSlot == null || toSlot.trim().isEmpty()) {
                warn("AF_SLOT_SWITCH missing to_slot");
                return;
            }
            toSlot = toSlot.trim();
            String cleanFrom = (fromSlot != null && !fromSlot.trim().isEmpty()) ? fromSlot.trim() : null;

            Object koin = koinComponent.getClass().getMethod("getKoin").invoke(koinComponent);
            Object scopeReg = koin.getClass().getMethod("getScopeRegistry").invoke(koin);
            Object rootScope = scopeReg.getClass().getMethod("getRootScope").invoke(scopeReg);

            Class<?> jvmMapping = Class.forName("kotlin.jvm.JvmClassMappingKt", false, cl);
            Method getKClass = jvmMapping.getMethod("getKotlinClass", Class.class);
            Method scopeGet = null;
            for (Method m : rootScope.getClass().getMethods()) {
                if (m.getName().equals("get") && m.getParameterCount() == 3) {
                    scopeGet = m;
                    break;
                }
            }
            if (scopeGet == null) {
                warn("Scope.get not found");
                return;
            }

            Class<?> hookRepoCls = Class.forName("lc2", false, cl);
            Class<?> devRepoCls = Class.forName("pe1", false, cl);
            Class<?> simRepoCls = Class.forName("s30", false, cl);
            Class<?> qh2Cls = Class.forName("qh2", false, cl);
            Class<?> hookConfigCls = Class.forName("com.androidfaker.data.repository.util.HookConfig", false, cl);

            Object hookRepo = scopeGet.invoke(rootScope, getKClass.invoke(null, hookRepoCls), null, null);
            Object devRepo = scopeGet.invoke(rootScope, getKClass.invoke(null, devRepoCls), null, null);
            Object simRepo = scopeGet.invoke(rootScope, getKClass.invoke(null, simRepoCls), null, null);

            Object stateFlow = hookRepoCls.getMethod("OooO0Oo").invoke(hookRepo);
            Object mapObj = stateFlow.getClass().getMethod("getValue").invoke(stateFlow);
            if (!(mapObj instanceof java.util.Map)) {
                warn("HookRepo map is null");
                return;
            }
            java.util.Map<String, Object> cfgMap = (java.util.Map<String, Object>) mapObj;

            Method copyDefault = null;
            for (Method m : hookConfigCls.getMethods()) {
                if (m.getName().equals("copy$default")) {
                    copyDefault = m;
                    break;
                }
            }
            if (copyDefault == null) {
                warn("HookConfig.copy$default not found");
                return;
            }

            File slotBase = new File(context.getFilesDir(), "slot_profiles");
            File toDir = new File(slotBase, toSlot);
            if (!toDir.exists()) toDir.mkdirs();

            java.util.Set<String> filterPkgs = new java.util.LinkedHashSet<>();
            if (targetPkgs != null) {
                for (String p : targetPkgs) {
                    if (p != null && !p.trim().isEmpty()) filterPkgs.add(p.trim());
                }
            }

            java.util.Random rng = new java.util.Random();
            int restoredCount = 0;
            int randomizedCount = 0;
            int snapCount = 0;
            String lastSummary = "";

            for (String pkg : filterPkgs) {
                Object cfg = cfgMap.get(pkg);
                if (cfg == null) continue;

                // 1) Save current slot's active profile before switching
                if (cleanFrom != null && !cleanFrom.equals(toSlot)) {
                    File fromDir = new File(slotBase, cleanFrom);
                    if (!fromDir.exists()) fromDir.mkdirs();
                    saveHookConfigJson(new File(fromDir, pkg + ".json"), cfg);
                }

                // 2) Load target slot's saved profile, or create one if missing
                File targetFile = new File(toDir, pkg + ".json");
                if (targetFile.exists()) {
                    Object restored = loadHookConfigJson(targetFile, cfg, copyDefault);
                    if (restored != null) {
                        hookRepoCls.getMethod("OooO00o", hookConfigCls).invoke(hookRepo, restored);
                        restoredCount++;
                        lastSummary = summarizeHookConfig(restored);
                        continue;
                    }
                }

                if (autoRandomize) {
                    RandomizeResult r = randomizeSingleConfig(
                            pkg, cfg, cl, devRepo, simRepo, devRepoCls, simRepoCls,
                            qh2Cls, hookConfigCls, copyDefault, rng);
                    hookRepoCls.getMethod("OooO00o", hookConfigCls).invoke(hookRepo, r.cfg);
                    saveHookConfigJson(targetFile, r.cfg);
                    randomizedCount++;
                    lastSummary = r.summary;
                } else {
                    saveHookConfigJson(targetFile, cfg);
                    snapCount++;
                    lastSummary = summarizeHookConfig(cfg);
                }
            }

            StringBuilder resSb = new StringBuilder();
            resSb.append("Faker Slot ").append(toSlot).append(": ");
            if (restoredCount > 0) resSb.append(restoredCount).append(" dipulihkan");
            if (randomizedCount > 0) {
                if (restoredCount > 0) resSb.append(", ");
                resSb.append(randomizedCount).append(" diacak baru");
            }
            if (snapCount > 0) {
                if (restoredCount > 0 || randomizedCount > 0) resSb.append(", ");
                resSb.append(snapCount).append(" disimpan");
            }
            if (restoredCount == 0 && randomizedCount == 0 && snapCount == 0) {
                resSb.append("tidak ada APK aktif di AF");
            }
            if (!lastSummary.isEmpty()) {
                resSb.append(" (").append(lastSummary).append(")");
            }

            String resultText = resSb.toString();
            info("AF_SLOT_SWITCH done: " + resultText);

            try {
                File syncFile = new File(context.getFilesDir(), "af_slot_sync_result.txt");
                try (FileOutputStream fos = new FileOutputStream(syncFile, false)) {
                    fos.write(resultText.getBytes(StandardCharsets.UTF_8));
                }
                if (!lastSummary.isEmpty()) {
                    File outFile = new File(context.getFilesDir(), "af_last_random.txt");
                    try (FileOutputStream fos = new FileOutputStream(outFile, false)) {
                        fos.write(lastSummary.getBytes(StandardCharsets.UTF_8));
                    }
                }
            } catch (Throwable ioErr) {
                warn("Failed writing af_slot_sync_result.txt", ioErr);
            }
        } catch (Throwable t) {
            warn("handleSlotSwitch failed", t);
        }
    }

    private static void saveHookConfigJson(File file, Object cfg) {
        try {
            org.json.JSONObject jo = new org.json.JSONObject();
            for (Field f : cfg.getClass().getDeclaredFields()) {
                if (java.lang.reflect.Modifier.isStatic(f.getModifiers())) continue;
                f.setAccessible(true);
                Object val = f.get(cfg);
                if (val == null) {
                    jo.put(f.getName(), org.json.JSONObject.NULL);
                } else if (val instanceof String || val instanceof Boolean
                        || val instanceof Integer || val instanceof Long
                        || val instanceof Double || val instanceof Float) {
                    jo.put(f.getName(), val);
                } else if (val instanceof java.util.List) {
                    org.json.JSONArray arr = new org.json.JSONArray();
                    for (Object item : (java.util.List<?>) val) {
                        arr.put(item);
                    }
                    jo.put(f.getName(), arr);
                }
            }
            try (FileOutputStream fos = new FileOutputStream(file, false)) {
                fos.write(jo.toString().getBytes(StandardCharsets.UTF_8));
            }
        } catch (Throwable t) {
            warn("saveHookConfigJson failed: " + file.getName(), t);
        }
    }

    private static Object loadHookConfigJson(File file, Object templateCfg, Method copyDefault) {
        try {
            byte[] data;
            try (FileInputStream fis = new FileInputStream(file)) {
                data = new byte[(int) file.length()];
                int read = 0;
                while (read < data.length) {
                    int n = fis.read(data, read, data.length - read);
                    if (n < 0) break;
                    read += n;
                }
            }
            org.json.JSONObject jo = new org.json.JSONObject(new String(data, StandardCharsets.UTF_8));
            Object[] args = buildCopyDefaultArgs(copyDefault);
            args[0] = templateCfg;
            args[args.length - 3] = -1;
            args[args.length - 2] = -1;
            args[args.length - 1] = null;
            Object clone = copyDefault.invoke(null, args);

            for (Field f : clone.getClass().getDeclaredFields()) {
                if (java.lang.reflect.Modifier.isStatic(f.getModifiers())) continue;
                String name = f.getName();
                if (!jo.has(name)) continue;
                f.setAccessible(true);
                if (jo.isNull(name)) {
                    if (!f.getType().isPrimitive()) f.set(clone, null);
                    continue;
                }
                Class<?> t = f.getType();
                if (t == String.class) {
                    f.set(clone, jo.optString(name, ""));
                } else if (t == boolean.class || t == Boolean.class) {
                    f.set(clone, jo.optBoolean(name));
                } else if (t == int.class || t == Integer.class) {
                    f.set(clone, jo.optInt(name));
                } else if (t == long.class || t == Long.class) {
                    f.set(clone, jo.optLong(name));
                } else if (t == float.class || t == Float.class) {
                    f.set(clone, (float) jo.optDouble(name));
                } else if (t == double.class || t == Double.class) {
                    f.set(clone, jo.optDouble(name));
                } else if (java.util.List.class.isAssignableFrom(t)) {
                    org.json.JSONArray arr = jo.optJSONArray(name);
                    if (arr != null) {
                        java.util.List<String> list = new java.util.ArrayList<>();
                        for (int i = 0; i < arr.length(); i++) {
                            list.add(arr.optString(i));
                        }
                        f.set(clone, list);
                    }
                }
            }
            return clone;
        } catch (Throwable t) {
            warn("loadHookConfigJson failed: " + file.getName(), t);
            return null;
        }
    }

    private static String summarizeHookConfig(Object cfg) {
        try {
            String brand = "";
            String model = "";
            String iso = "";
            try { brand = String.valueOf(cfg.getClass().getMethod("getBrand").invoke(cfg)); } catch (Throwable ignored) {}
            try { model = String.valueOf(cfg.getClass().getMethod("getModel").invoke(cfg)); } catch (Throwable ignored) {}
            try { iso = String.valueOf(cfg.getClass().getMethod("getSimCountryIso").invoke(cfg)); } catch (Throwable ignored) {}
            String title = ((brand != null && !"null".equals(brand) ? brand : "") + " "
                    + (model != null && !"null".equals(model) ? model : "")).trim();
            if (title.isEmpty()) title = "Profil Dipulihkan";
            if (iso != null && !iso.isEmpty() && !"null".equals(iso)) {
                title += " · " + iso.toUpperCase(java.util.Locale.ROOT);
            }
            return title;
        } catch (Throwable ignored) {
            return "Profil Dipulihkan";
        }
    }

    private static Object[] buildCopyDefaultArgs(Method copyDefault) {
        Class<?>[] pTypes = copyDefault.getParameterTypes();
        Object[] args = new Object[pTypes.length];
        for (int i = 0; i < pTypes.length; i++) {
            if (pTypes[i] == boolean.class) args[i] = Boolean.FALSE;
            else if (pTypes[i] == int.class) args[i] = 0;
        }
        return args;
    }
}
