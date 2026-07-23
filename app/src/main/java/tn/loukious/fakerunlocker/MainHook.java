package tn.loukious.fakerunlocker;

import android.util.Log;

import org.luckypray.dexkit.DexKitBridge;

import io.github.libxposed.api.XposedModule;

/**
 * FakerUnlocker entrypoint.
 *
 * MainHook now owns package filtering and DexKit bridge lifecycle,
 * while all patch implementation lives in FakerPatches.
 */
public final class MainHook extends XposedModule {

    private static volatile boolean dexKitLoaded = false;

    private static final String TAG = "FakerUnlocker";
    private static final String TARGET_PACKAGE = "com.android1500.androidfaker";
    private static final String BUILD_MARKER = "2026-07-23-api101-beta-9-6";

    private FakerPatches patches;

    public MainHook() {
        // Required public no-arg constructor for the modern libxposed runtime.
    }

    @Override
    public void onModuleLoaded(ModuleLoadedParam param) {
        patches = new FakerPatches(this, TAG);
        log(Log.INFO, TAG, "Build marker " + BUILD_MARKER
                + "; Xposed API " + getApiVersion()
                + "; process " + param.getProcessName());
    }

    @Override
    public void onPackageReady(PackageReadyParam param) {
        if (!param.isFirstPackage()) {
            return;
        }

        String packageName = param.getPackageName();
        log(Log.INFO, TAG, "Hooking " + packageName);

        ClassLoader cl = param.getClassLoader();
        FakerPatches activePatches = patches;
        if (activePatches == null) {
            activePatches = new FakerPatches(this, TAG);
            patches = activePatches;
        }

        if (!TARGET_PACKAGE.equals(packageName)) {
            // Keep non-target processes lightweight and only patch the native abort
            // watchdog path.
            // Do not load DexKit here.
            log(Log.INFO, TAG, "Applying target-app native stability hooks to " + packageName);
            activePatches.installTargetAppNativeStability(
                    cl, param.getApplicationInfo().nativeLibraryDir);
            return;
        }

        log(Log.INFO, TAG, "Applying full UI app patches to " + TARGET_PACKAGE);
        String apkPath = param.getApplicationInfo().sourceDir;

        // LAYER 0: Native anti-tamper neutralization for UI App
        activePatches.installUiAppNativeBypass(cl);

        // Cache the decrypted spoofing DEX so target apps can load it
        // (they may not have PackageManager visibility to the Faker package)
        activePatches.cacheDecryptedDex(apkPath);

        // The exact beta-9-6 targets do not depend on DexKit. Keep them active
        // even if DexKit cannot load on a particular device.
        boolean exactHooksComplete = activePatches.installDirectPatches(cl);
        if (exactHooksComplete) {
            log(Log.INFO, TAG, "All exact beta-9-6 hooks installed successfully");
            return;
        }

        log(Log.WARN, TAG, "One or more exact hooks missed; starting DexKit fallbacks");
        try {
            ensureDexKitLoaded();
        } catch (Throwable t) {
            log(Log.ERROR, TAG, "Failed to load DexKit", t);
            return;
        }

        // DexKit-resolved hooks
        try (DexKitBridge bridge = DexKitBridge.create(apkPath)) {
            if (bridge == null) {
                log(Log.ERROR, TAG, "DexKitBridge.create returned null");
                return;
            }

            activePatches.installDexKitPatches(bridge, cl);
        } catch (Throwable t) {
            log(Log.ERROR, TAG, "DexKit error", t);
            return;
        }

        log(Log.INFO, TAG, "All hooks installed successfully");
    }

    private static synchronized void ensureDexKitLoaded() {
        if (!dexKitLoaded) {
            System.loadLibrary("dexkit");
            dexKitLoaded = true;
        }
    }
}
