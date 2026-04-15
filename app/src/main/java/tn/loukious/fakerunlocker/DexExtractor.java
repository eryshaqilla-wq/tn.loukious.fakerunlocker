package tn.loukious.fakerunlocker;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;

/**
 * Extracts the DEX payload from Android Faker's {@code libaf_native.so} at
 * runtime.
 *
 * <p>
 * The blob is XOR-encrypted with key {@code 0x32}. The encrypted DEX starts
 * directly (no null header) inside the {@code .data} section of the ELF binary.
 *
 * <p>
 * Search strategy:
 * <ol>
 * <li>Scan for the XOR-encrypted {@code "dex\n"} magic
 * ({@code 0x56 0x57 0x4A 0x38}).</li>
 * <li>Read the file-size field from the encrypted DEX header (offset 32,
 * little-endian
 * uint32, XOR'd with {@code 0x32}).</li>
 * <li>Decrypt the entire blob and validate.</li>
 * </ol>
 */
final class DexExtractor {

    private static final byte XOR_KEY = 0x32;
    private static final int DEX_FILE_SIZE_OFFSET = 32;

    private DexExtractor() {
    }

    // ── Public API ────────────────────────────────────────────────────────────

    /**
     * Extracts the DEX from {@code libaf_native.so} on disk.
     *
     * @param nativeLibraryDir directory containing the extracted .so
     * @return decrypted DEX bytes, or {@code null} if not found
     */
    static byte[] extract(String nativeLibraryDir) throws IOException {
        if (nativeLibraryDir == null)
            return null;

        File soFile = new File(nativeLibraryDir, "libaf_native.so");
        if (!soFile.exists() || !soFile.isFile())
            return null;

        return decryptDexFromSoBytes(readFully(soFile));
    }

    /**
     * Extracts the DEX from {@code libaf_native.so} inside an APK ZIP.
     *
     * <p>
     * Required when {@code extractNativeLibs=false} — the .so stays inside
     * the APK as a ZIP entry rather than being extracted to disk.
     *
     * @param apkPath path to the APK file (e.g. {@code appInfo.sourceDir})
     * @return decrypted DEX bytes, or {@code null} if not found
     */
    static byte[] extractFromApk(String apkPath) throws IOException {
        if (apkPath == null)
            return null;

        File apkFile = new File(apkPath);
        if (!apkFile.exists() || !apkFile.isFile())
            return null;

        try (java.util.zip.ZipFile zip = new java.util.zip.ZipFile(apkFile)) {
            java.util.Enumeration<? extends java.util.zip.ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                java.util.zip.ZipEntry entry = entries.nextElement();
                if (!entry.getName().endsWith("libaf_native.so"))
                    continue;

                java.io.InputStream is = zip.getInputStream(entry);
                java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int n;
                while ((n = is.read(buf)) != -1)
                    baos.write(buf, 0, n);
                is.close();

                byte[] dex = decryptDexFromSoBytes(baos.toByteArray());
                if (dex != null)
                    return dex;
            }
        }
        return null;
    }

    // ── Core decryption ──────────────────────────────────────────────────────

    private static byte[] decryptDexFromSoBytes(byte[] so) {
        // Encrypted "dex" prefix: 'd'^0x32, 'e'^0x32, 'x'^0x32
        final byte e_d = (byte) 0x56, e_e = (byte) 0x57, e_x = (byte) 0x4A;

        for (int i = 0, limit = so.length - 64; i <= limit; i++) {
            if (so[i] != e_d || so[i + 1] != e_e || so[i + 2] != e_x)
                continue;

            // Verify full magic: must decrypt to "dex\n"
            if ((so[i + 3] ^ XOR_KEY) != '\n')
                continue;

            // Read file_size at offset 32 (LE uint32, encrypted)
            int sizeOff = i + DEX_FILE_SIZE_OFFSET;
            if (sizeOff + 4 > so.length)
                continue;
            int dexSize = decryptLeInt(so, sizeOff);
            if (dexSize <= 0 || i + dexSize > so.length)
                continue;

            // Decrypt the blob
            byte[] dex = new byte[dexSize];
            for (int k = 0; k < dexSize; k++) {
                dex[k] = (byte) (so[i + k] ^ XOR_KEY);
            }

            // Final sanity-check
            if (dex[0] == 'd' && dex[1] == 'e' && dex[2] == 'x')
                return dex;
        }
        return null;
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static int decryptLeInt(byte[] buf, int off) {
        return ((buf[off] ^ XOR_KEY) & 0xFF)
                | (((buf[off + 1] ^ XOR_KEY) & 0xFF) << 8)
                | (((buf[off + 2] ^ XOR_KEY) & 0xFF) << 16)
                | (((buf[off + 3] ^ XOR_KEY) & 0xFF) << 24);
    }

    private static byte[] readFully(File file) throws IOException {
        long len = file.length();
        if (len > 32 * 1024 * 1024) {
            throw new IOException("libaf_native.so suspiciously large: " + len);
        }
        byte[] buf = new byte[(int) len];
        try (FileInputStream fis = new FileInputStream(file)) {
            int pos = 0;
            while (pos < buf.length) {
                int n = fis.read(buf, pos, buf.length - pos);
                if (n < 0)
                    break;
                pos += n;
            }
        }
        return buf;
    }
}
