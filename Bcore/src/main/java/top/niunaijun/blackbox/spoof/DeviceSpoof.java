package top.niunaijun.blackbox.spoof;

import android.os.Build;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileReader;
import java.io.FileWriter;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import top.canyie.pine.Pine;
import top.canyie.pine.callback.MethodHook;
import top.niunaijun.blackbox.core.env.BEnvironment;
import top.niunaijun.blackbox.utils.Slog;

/**
 * 机型伪装：在分身进程绑定应用时（makeApplication 之前）改写该进程看到的设备标识。
 *
 * 两层生效：
 * 1) 反射改写 android.os.Build 的静态字段（BRAND / MODEL / FINGERPRINT 等），
 *    覆盖绝大多数直接读 Build.* 的应用；
 * 2) 用 Pine hook android.os.SystemProperties.get，让读 ro.product.* /
 *    ro.build.* 系统属性的应用也拿到伪装值。
 *
 * 配置存于宿主 system/device-spoof.conf，每行一条：
 *   包名 用户ID(或*) 预置机型key
 * 由宿主长按菜单「机型伪装」写入，分身停止后重新打开生效（与热修复相同语义）。
 * 进程被复用给另一个分身时，apply 会按新分身的配置重设或还原真实值。
 *
 * 边界：只改 Java 层可见的机型标识；GPU/传感器/基带等深层指纹与 native
 * __system_property_get 不在覆盖范围内，强检测应用仍可能识破。
 */
public class DeviceSpoof {

    private static final String TAG = "DeviceSpoof";

    public static class Profile {
        public final String key;
        public final String label;
        public final String brand;
        public final String manufacturer;
        public final String model;
        public final String device;
        public final String product;
        public final String board;
        public final String hardware;
        public final String fingerprint;
        public final String display;
        public final String buildId;
        public final String host;
        public final String bootloader;
        private Map<String, String> props;

        Profile(String key, String label, String brand, String manufacturer, String model,
                String device, String product, String board, String hardware,
                String fingerprint, String display, String buildId, String host, String bootloader) {
            this.key = key;
            this.label = label;
            this.brand = brand;
            this.manufacturer = manufacturer;
            this.model = model;
            this.device = device;
            this.product = product;
            this.board = board;
            this.hardware = hardware;
            this.fingerprint = fingerprint;
            this.display = display;
            this.buildId = buildId;
            this.host = host;
            this.bootloader = bootloader;
        }

        /** ro.* 系统属性映射：product 的 system/vendor/odm 变体一并覆盖。 */
        public Map<String, String> props() {
            if (props != null) {
                return props;
            }
            Map<String, String> m = new HashMap<>();
            String[] scopes = {"", "system.", "vendor.", "odm.", "product."};
            for (String s : scopes) {
                m.put("ro.product." + s + "brand", brand);
                m.put("ro.product." + s + "manufacturer", manufacturer);
                m.put("ro.product." + s + "model", model);
                m.put("ro.product." + s + "device", device);
                m.put("ro.product." + s + "name", product);
            }
            m.put("ro.build.fingerprint", fingerprint);
            m.put("ro.build.display.id", display);
            m.put("ro.build.id", buildId);
            m.put("ro.build.host", host);
            m.put("ro.build.type", "user");
            m.put("ro.build.tags", "release-keys");
            m.put("ro.bootloader", bootloader);
            m.put("ro.hardware", hardware);
            m.put("ro.product.board", board);
            m.put("ro.build.product", device);
            props = m;
            return m;
        }
    }

    public static final List<Profile> PRESETS = new ArrayList<>();

    static {
        PRESETS.add(new Profile("xiaomi13", "小米 13",
                "Xiaomi", "Xiaomi", "2211133C", "fuxi", "fuxi", "kalama", "qcom",
                "Xiaomi/fuxi/fuxi:13/TKQ1.220905.001/V14.0.26.0.TMCCNXM:user/release-keys",
                "TKQ1.220905.001", "TKQ1.220905.001", "pangu-build-component-system-103233-pt7gj", "unknown"));
        PRESETS.add(new Profile("redmik60", "Redmi K60",
                "Redmi", "Xiaomi", "23013RK75C", "mondrian", "mondrian", "taro", "qcom",
                "Redmi/mondrian/mondrian:13/TKQ1.220905.001/V14.0.28.0.TMNCNXM:user/release-keys",
                "TKQ1.220905.001", "TKQ1.220905.001", "pangu-build-component-system-106776-d7kz1", "unknown"));
        PRESETS.add(new Profile("samsungs23", "三星 Galaxy S23",
                "samsung", "samsung", "SM-S9110", "dm1q", "dm1qzhx", "kalama", "qcom",
                "samsung/dm1qzhx/dm1q:13/TP1A.220624.014/S9110ZCU1AWD3:user/release-keys",
                                
                "TP1A.220624.014.S9110ZCU1AWD3", "TP1A.220624.014", "21DKGB17", "S9110ZCU1AWD3"));
        PRESETS.add(new Profile("samsungs24ultra", "三星 Galaxy S24 Ultra",
                                        "samsung", "samsung", "SM-S9280", "e3q", "e3qzhx", "pineapple", "qcom",
                                        "samsung/e3qzhx/e3q:14/UP1A.231005.007/S9280ZCU1AWM9:user/release-keys",
                                        "UP1A.231005.007.S9280ZCU1AWM9", "UP1A.231005.007", "21DKGB17", "S9280ZCU1AWM9"));
        PRESETS.add(new Profile("samsungs24", "三星 Galaxy S24",
                                        "samsung", "samsung", "SM-S9210", "e1q", "e1qzhx", "pineapple", "qcom",
                                        "samsung/e1qzhx/e1q:14/UP1A.231005.007/S9210ZCU1AWM9:user/release-keys",
                                        "UP1A.231005.007.S9210ZCU1AWM9", "UP1A.231005.007", "21DKGB17", "S9210ZCU1AWM9"));
        PRESETS.add(new Profile("pixel8pro", "谷歌 Pixel 8 Pro",
                                        "google", "Google", "Pixel 8 Pro", "husky", "husky", "zuma", "zuma",
                                        "google/husky/husky:14/UD1A.230803.041/10808477:user/release-keys",
                                        "UD1A.230803.041", "UD1A.230803.041", "abfarm-release-2004-0033", "ripcurrent-1.0-9894666"));
        PRESETS.add(new Profile("pixel9pro", "谷歌 Pixel 9 Pro",
                                        "google", "Google", "Pixel 9 Pro", "caiman", "caiman", "zumapro", "zumapro",
                                        "google/caiman/caiman:15/AP3A.241005.015/12424118:user/release-keys",
                                        "AP3A.241005.015", "AP3A.241005.015", "abfarm-release-2004-0071", "caiman-1.0-12013246"));
        
        PRESETS.add(new Profile("huaweimate50", "华为 Mate 50",
                                
                "HUAWEI", "HUAWEI", "CET-AL00", "HWCET", "CET-AL00", "taro", "qcom",
                "HUAWEI/CET-AL00/HWCET:12/HUAWEICET-AL00/104.2.0.168C00:user/release-keys",
                "CET-AL00 4.2.0.168(C00E160R3P4)", "HUAWEICET-AL00", "ecs-10-26-11-121-066162036047-0596855392", "unknown"));
        PRESETS.add(new Profile("oppofindx6", "OPPO Find X6",
                "OPPO", "OPPO", "PGEM10", "OP528BL1", "PGEM10", "mt6983", "mt6983",
                "OPPO/PGEM10/OP528BL1:13/TP1A.220905.001/1681111111:user/release-keys",
                "PGEM10_13.1.0.120(CN01)", "TP1A.220905.001", "opi-build-1677744000", "unknown"));
        PRESETS.add(new Profile("vivox90", "vivo X90",
                "vivo", "vivo", "V2241A", "PD2241", "PD2241", "mt6983", "mt6983",
                "vivo/PD2241/PD2241:13/TP1A.220624.014/compiler12092030:user/release-keys",
                "TP1A.220624.014 release-keys", "TP1A.220624.014", "comdg01146228", "unknown"));
    }

    public static Profile findPreset(String key) {
        if (key == null) {
            return null;
        }
        for (Profile p : PRESETS) {
            if (p.key.equals(key)) {
                return p;
            }
        }
        return null;
    }

    // ---------------- 配置读写（device-spoof.conf） ----------------

    private static List<String[]> readEntries() {
        List<String[]> entries = new ArrayList<>();
        File conf = BEnvironment.getDeviceSpoofConf();
        if (!conf.isFile()) {
            return entries;
        }
        BufferedReader reader = null;
        try {
            reader = new BufferedReader(new FileReader(conf));
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                String[] parts = line.split("\\s+");
                if (parts.length == 3) {
                    entries.add(parts);
                }
            }
        } catch (Throwable t) {
            Slog.w(TAG, "read device-spoof.conf failed", t);
        } finally {
            if (reader != null) {
                try {
                    reader.close();
                } catch (Throwable ignored) {
                }
            }
        }
        return entries;
    }

    /** 当前分身（包名+用户）选中的预置 key；null 表示不伪装。精确用户优先于 *。 */
    public static synchronized String getProfileKey(String packageName, int userId) {
        String star = null;
        for (String[] e : readEntries()) {
            if (!e[0].equals(packageName)) {
                continue;
            }
            if (e[1].equals(String.valueOf(userId))) {
                return e[2];
            }
            if (e[1].equals("*")) {
                star = e[2];
            }
        }
        return star;
    }

    /** 写入/清除某分身的机型伪装配置；presetKey 为 null 表示清除。 */
    public static synchronized void setProfile(String packageName, int userId, String presetKey) {
        List<String[]> entries = readEntries();
        List<String[]> kept = new ArrayList<>();
        for (String[] e : entries) {
            if (e[0].equals(packageName) && e[1].equals(String.valueOf(userId))) {
                continue;
            }
            kept.add(e);
        }
        if (presetKey != null) {
            kept.add(new String[]{packageName, String.valueOf(userId), presetKey});
        }
        File conf = BEnvironment.getDeviceSpoofConf();
        BufferedWriter writer = null;
        try {
            if (conf.getParentFile() != null) {
                conf.getParentFile().mkdirs();
            }
            writer = new BufferedWriter(new FileWriter(conf, false));
            writer.write("# device spoof config: <package> <userId|*> <presetKey>\n");
            for (String[] e : kept) {
                writer.write(e[0] + " " + e[1] + " " + e[2] + "\n");
            }
        } catch (Throwable t) {
            Slog.e(TAG, "write device-spoof.conf failed", t);
        } finally {
            if (writer != null) {
                try {
                    writer.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    // ---------------- 生效（分身进程内调用） ----------------

    private static final String[] FIELD_NAMES = {
            "BRAND", "MANUFACTURER", "MODEL", "DEVICE", "PRODUCT", "BOARD",
            "HARDWARE", "FINGERPRINT", "DISPLAY", "ID", "HOST", "TAGS", "TYPE", "BOOTLOADER"
    };

    private static Map<String, String> sOriginalFields;
    private static volatile Profile sCurrent;
    private static boolean sHookInstalled;

    public static void apply(String packageName, int userId) {
        try {
            captureOriginals();
            Profile profile = findPreset(getProfileKey(packageName, userId));
            if (profile == null) {
                restoreFields();
                sCurrent = null;
                return;
            }
            setField("BRAND", profile.brand);
            setField("MANUFACTURER", profile.manufacturer);
            setField("MODEL", profile.model);
            setField("DEVICE", profile.device);
            setField("PRODUCT", profile.product);
            setField("BOARD", profile.board);
            setField("HARDWARE", profile.hardware);
            setField("FINGERPRINT", profile.fingerprint);
            setField("DISPLAY", profile.display);
            setField("ID", profile.buildId);
            setField("HOST", profile.host);
            setField("TAGS", "release-keys");
            setField("TYPE", "user");
            setField("BOOTLOADER", profile.bootloader);
            sCurrent = profile;
            installPropsHook();
            Slog.i(TAG, "device spoof applied: " + packageName + " -> " + profile.key
                    + " (" + profile.model + ")");
        } catch (Throwable t) {
            Slog.e(TAG, "device spoof apply failed: " + packageName, t);
        }
    }

    private static void captureOriginals() {
        if (sOriginalFields != null) {
            return;
        }
        Map<String, String> map = new LinkedHashMap<>();
        for (String name : FIELD_NAMES) {
            try {
                Field f = Build.class.getField(name);
                f.setAccessible(true);
                Object v = f.get(null);
                if (v instanceof String) {
                    map.put(name, (String) v);
                }
            } catch (Throwable ignored) {
            }
        }
        sOriginalFields = map;
    }

    private static void restoreFields() {
        if (sOriginalFields == null) {
            return;
        }
        for (Map.Entry<String, String> e : sOriginalFields.entrySet()) {
            setField(e.getKey(), e.getValue());
        }
    }

    private static void setField(String name, String value) {
        try {
            Field f = Build.class.getField(name);
            f.setAccessible(true);
            f.set(null, value);
        } catch (Throwable t) {
            Slog.w(TAG, "set Build." + name + " failed", t);
        }
    }

    private static synchronized void installPropsHook() {
        if (sHookInstalled) {
            return;
        }
        sHookInstalled = true;
        try {
            Class<?> sp = Class.forName("android.os.SystemProperties");
            Method get1 = sp.getDeclaredMethod("get", String.class);
            get1.setAccessible(true);
            Pine.hook(get1, new MethodHook() {
                @Override
                public void beforeCall(Pine.CallFrame callFrame) {
                    Profile p = sCurrent;
                    if (p == null || callFrame.args == null || callFrame.args.length < 1) {
                        return;
                    }
                    Object key = callFrame.args[0];
                    if (key instanceof String) {
                        String v = p.props().get(key);
                        if (v != null) {
                            callFrame.setResult(v);
                        }
                    }
                }
            });
            Method get2 = sp.getDeclaredMethod("get", String.class, String.class);
            get2.setAccessible(true);
            Pine.hook(get2, new MethodHook() {
                @Override
                public void beforeCall(Pine.CallFrame callFrame) {
                    Profile p = sCurrent;
                    if (p == null || callFrame.args == null || callFrame.args.length < 1) {
                        return;
                    }
                    Object key = callFrame.args[0];
                    if (key instanceof String) {
                        String v = p.props().get(key);
                        if (v != null) {
                            callFrame.setResult(v);
                        }
                    }
                }
            });
            Slog.i(TAG, "SystemProperties hook installed");
        } catch (Throwable t) {
            // hook 失败只降级到 Build 字段层，不影响分身启动
            Slog.w(TAG, "SystemProperties hook failed, Build fields only", t);
        }
    }
}
