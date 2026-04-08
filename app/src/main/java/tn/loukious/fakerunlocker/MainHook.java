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

    static {
        System.loadLibrary("dexkit");
    }

    private static final String TAG = "FakerUnlocker";
    private static final String TARGET_PACKAGE = "com.android1500.androidfaker";

    private final FakerPatches patches = new FakerPatches(TAG);

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        if (!TARGET_PACKAGE.equals(lpparam.packageName)) {
            return;
        }

        XposedBridge.log(TAG + ": Hooking " + TARGET_PACKAGE);

        ClassLoader cl = lpparam.classLoader;
        String apkPath = lpparam.appInfo.sourceDir;

        // LAYER 0: Native anti-tamper neutralization (must be first)
        patches.installNativeBypass(cl);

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
}
