package tn.loukious.fakerunlocker;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import org.luckypray.dexkit.DexKitBridge;

/**
 * FakerUnlocker entrypoint.
 *
 * MainHook now owns package filtering and DexKit bridge lifecycle,
 * while all patch implementation lives in FakerPatches.
 */
public class MainHook implements IXposedHookLoadPackage {

    private static volatile boolean dexKitLoaded = false;
    private static volatile boolean buildMarkerLogged = false;

    private static final String TAG = "FakerUnlocker";
    private static final String TARGET_PACKAGE = "com.android1500.androidfaker";
    private static final String BUILD_MARKER = "2026-04-09-target-loader-watch";

    private final FakerPatches patches = new FakerPatches(TAG);

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        if (!buildMarkerLogged) {
            buildMarkerLogged = true;
            XposedBridge.log(TAG + ": Build marker " + BUILD_MARKER);
        }
        XposedBridge.log(TAG + ": Hooking " + lpparam.packageName);

        ClassLoader cl = lpparam.classLoader;

        if (!TARGET_PACKAGE.equals(lpparam.packageName)) {
            // Keep non-target processes lightweight and only patch the native abort
            // watchdog path.
            // Do not load DexKit here.
            XposedBridge.log(TAG + ": Applying target-app native stability hooks to " + lpparam.packageName);
            patches.installTargetAppNativeStability(cl, lpparam.appInfo.nativeLibraryDir);
            return;
        }

        XposedBridge.log(TAG + ": Applying full UI App patches to " + TARGET_PACKAGE);
        String apkPath = lpparam.appInfo.sourceDir;

        // LAYER 0: Native anti-tamper neutralization for UI App
        patches.installUiAppNativeBypass(cl);

        // Cache the decrypted spoofing DEX so target apps can load it
        // (they may not have PackageManager visibility to the Faker package)
        patches.cacheDecryptedDex(apkPath);

        ensureDexKitLoaded();

        // DexKit-resolved hooks
        try (DexKitBridge bridge = DexKitBridge.create(apkPath)) {
            if (bridge == null) {
                XposedBridge.log(TAG + ": [FAIL] DexKitBridge.create returned null");
                return;
            }

            patches.installDexKitPatches(bridge, cl);
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": [FAIL] DexKit error: " + t.getMessage());
        }

        XposedBridge.log(TAG + ": All hooks installed successfully");
    }

    private static synchronized void ensureDexKitLoaded() {
        if (!dexKitLoaded) {
            System.loadLibrary("dexkit");
            dexKitLoaded = true;
        }
    }
}
