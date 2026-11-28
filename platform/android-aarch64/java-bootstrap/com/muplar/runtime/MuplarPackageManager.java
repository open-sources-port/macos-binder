package com.muplar.runtime;

import android.content.ComponentName;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.ChangedPackages;
import android.content.pm.FeatureInfo;
import android.content.pm.InstrumentationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageItemInfo;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.content.pm.MuplarPackageManagerBridge;
import android.content.pm.PermissionGroupInfo;
import android.content.pm.PermissionInfo;
import android.content.pm.ProviderInfo;
import android.content.pm.ResolveInfo;
import android.content.pm.ServiceInfo;
import android.content.pm.SharedLibraryInfo;
import android.content.pm.VersionedPackage;
import android.content.res.Resources;
import android.content.res.XmlResourceParser;
import android.graphics.Rect;
import android.graphics.Color;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.Drawable;
import android.os.UserHandle;
import java.util.Collections;
import java.util.List;

public final class MuplarPackageManager extends MuplarPackageManagerBridge {
    private final String packageName;
    private final ApplicationInfo applicationInfo;
    private final Resources resources;
    private final MuplarServiceResolver serviceResolver = new MuplarServiceResolver(this);

    public MuplarPackageManager(String packageName,
                                ApplicationInfo applicationInfo,
                                Resources resources) {
        this.packageName = packageName;
        this.applicationInfo = applicationInfo;
        this.resources = resources;
    }

    @Override public void addPackageToPreferred(String packageName) {}
    @Override public boolean addPermission(PermissionInfo info) { return false; }
    @Override public boolean addPermissionAsync(PermissionInfo info) { return false; }
    @Override public void addPreferredActivity(IntentFilter filter, int match,
            ComponentName[] set, ComponentName activity) {}
    @Override public boolean canRequestPackageInstalls() { return false; }
    @Override public String[] canonicalToCurrentPackageNames(String[] names) { return names; }
    @Override public int checkPermission(String permName, String pkgName) {
        return PERMISSION_GRANTED;
    }
    // The runtime does not yet assign distinct, stable per-package UIDs.
    @Override public int checkSignatures(int uid1, int uid2) { return SIGNATURE_UNKNOWN_PACKAGE; }
    @Override public int checkSignatures(String pkg1, String pkg2) {
        try {
            android.content.pm.Signature[] first = getPackageInfo(pkg1, GET_SIGNATURES).signatures;
            android.content.pm.Signature[] second = getPackageInfo(pkg2, GET_SIGNATURES).signatures;
            if (first == null || first.length == 0) {
                return second == null || second.length == 0
                    ? SIGNATURE_NEITHER_SIGNED : SIGNATURE_FIRST_NOT_SIGNED;
            }
            if (second == null || second.length == 0) return SIGNATURE_SECOND_NOT_SIGNED;
            return new java.util.HashSet<>(java.util.Arrays.asList(first)).equals(
                new java.util.HashSet<>(java.util.Arrays.asList(second)))
                ? SIGNATURE_MATCH : SIGNATURE_NO_MATCH;
        } catch (NameNotFoundException e) {
            return SIGNATURE_UNKNOWN_PACKAGE;
        }
    }
    @Override public void clearInstantAppCookie() {}
    @Override public void clearPackagePreferredActivities(String packageName) {}
    @Override public String[] currentToCanonicalPackageNames(String[] names) { return names; }
    @Override public void extendVerificationTimeout(int id, int codeAtTimeout, long timeout) {}
    @Override public Drawable getActivityBanner(ComponentName activity) { return null; }
    @Override public Drawable getActivityBanner(Intent intent) { return null; }
    @Override public Drawable getActivityIcon(ComponentName activity) { return defaultIcon(); }
    @Override public Drawable getActivityIcon(Intent intent) { return defaultIcon(); }
    @Override public ActivityInfo getActivityInfo(ComponentName component, int flags)
            throws NameNotFoundException {
        if (component != null) {
            String targetCls = component.getClassName();
            if (targetCls != null && targetCls.startsWith(".")) {
                targetCls = component.getPackageName() + targetCls;
            }
            for (MuplarServices.InstalledPackage pkg :
                    MuplarServices.queryInstalledPackages()) {
                if (component.getPackageName().equals(pkg.packageName)) {
                    if (targetCls == null || targetCls.isEmpty()
                        || targetCls.equals(pkg.activity)
                        || (pkg.activity != null && pkg.activity.endsWith(targetCls))) {
                        return createActivityInfo(pkg);
                    }
                }
            }
            if (this.packageName.equals(component.getPackageName())) {
                ActivityInfo ai = new ActivityInfo();
                ai.packageName = this.packageName;
                ai.name = component.getClassName();
                ai.applicationInfo = this.applicationInfo;
                return ai;
            }
        }
        throw new NameNotFoundException(component != null
            ? component.flattenToShortString() : "");
    }
    @Override public Drawable getActivityLogo(ComponentName activity) { return null; }
    @Override public Drawable getActivityLogo(Intent intent) { return null; }
    @Override public List<PermissionGroupInfo> getAllPermissionGroups(int flags) {
        return Collections.emptyList();
    }
    @Override public Drawable getApplicationBanner(ApplicationInfo info) { return null; }
    @Override public Drawable getApplicationBanner(String packageName) { return null; }
    @Override public int getApplicationEnabledSetting(String packageName) {
        return COMPONENT_ENABLED_STATE_DEFAULT;
    }
    @Override public Drawable getApplicationIcon(ApplicationInfo info) { return defaultIcon(); }
    @Override public Drawable getApplicationIcon(String packageName) { return defaultIcon(); }
    @Override public ApplicationInfo getApplicationInfo(String packageName, int flags)
            throws NameNotFoundException {
        return getPackageInfo(packageName, flags).applicationInfo;
    }
    @Override public ApplicationInfo getApplicationInfo(String packageName, ApplicationInfoFlags flags)
            throws NameNotFoundException {
        return getApplicationInfo(packageName, (int) flags.getValue());
    }
    @Override public CharSequence getApplicationLabel(ApplicationInfo info) {
        return info != null && info.packageName != null ? info.packageName : packageName;
    }
    @Override public Drawable getApplicationLogo(ApplicationInfo info) { return null; }
    @Override public Drawable getApplicationLogo(String packageName) { return null; }
    @Override public ChangedPackages getChangedPackages(int sequenceNumber) { return null; }
    @Override public int getComponentEnabledSetting(ComponentName componentName) {
        return COMPONENT_ENABLED_STATE_DEFAULT;
    }
    private static final java.util.Map<String, Resources> packageResourcesCache =
        new java.util.concurrent.ConcurrentHashMap<>();

    private Resources getResourcesForPackage(String targetPackage, ApplicationInfo appInfo) {
        if (targetPackage == null || targetPackage.isEmpty() || targetPackage.equals(packageName)) {
            return resources;
        }
        Resources res = packageResourcesCache.get(targetPackage);
        if (res != null) return res;
        String apk = null;
        if (appInfo != null && appInfo.sourceDir != null && !appInfo.sourceDir.isEmpty()) {
            apk = appInfo.sourceDir;
        } else {
            MuplarServices.InstalledPackage pkg = MuplarServices.findInstalledPackage(targetPackage);
            if (pkg != null && pkg.apk != null && !pkg.apk.isEmpty()) {
                apk = pkg.apk;
            }
        }
        if (apk != null && !apk.isEmpty()) {
            res = MuplarContext.createResources(apk);
            if (res != null) {
                packageResourcesCache.put(targetPackage, res);
                return res;
            }
        }
        return resources;
    }

    private Drawable loadIconFromApk(String targetPackage) {
        if (targetPackage == null || targetPackage.isEmpty()) return null;
        MuplarServices.InstalledPackage pkg = MuplarServices.findInstalledPackage(targetPackage);
        if (pkg == null || pkg.apk == null || pkg.apk.isEmpty()) return null;
        try (java.util.zip.ZipFile zip = new java.util.zip.ZipFile(pkg.apk)) {
            java.util.zip.ZipEntry entry = null;
            if (pkg.iconPath != null && !pkg.iconPath.isEmpty()) {
                entry = zip.getEntry(pkg.iconPath.startsWith("/") ? pkg.iconPath.substring(1) : pkg.iconPath);
            }
            if (entry == null) {
                java.util.Enumeration<? extends java.util.zip.ZipEntry> entries = zip.entries();
                while (entries.hasMoreElements()) {
                    java.util.zip.ZipEntry e = entries.nextElement();
                    String name = e.getName();
                    if ((name.endsWith(".png") || name.endsWith(".webp")) &&
                        (name.contains("ic_launcher") || name.contains("icon") || name.contains("logo"))) {
                        entry = e;
                        if (name.contains("xxhdpi") || name.contains("xxxhdpi")) break;
                    }
                }
            }
            if (entry != null) {
                try (java.io.InputStream is = zip.getInputStream(entry)) {
                    android.graphics.Bitmap bitmap = android.graphics.BitmapFactory.decodeStream(is);
                    if (bitmap != null) {
                        return new android.graphics.drawable.BitmapDrawable(resources, bitmap);
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    @Override public Drawable getDefaultActivityIcon() { return defaultIcon(); }
    @Override public Drawable getDrawable(String packageName, int resId, ApplicationInfo appInfo) {
        try {
            Resources res = getResourcesForPackage(packageName, appInfo);
            return res != null ? res.getDrawable(resId, null) : resources.getDrawable(resId, null);
        } catch (Throwable ignored) { return null; }
    }
    @Override protected Drawable muplarLoadItemIcon(PackageItemInfo itemInfo,
                                                    ApplicationInfo appInfo) {
        Drawable drawable = null;
        if (itemInfo != null && itemInfo.icon != 0) {
            try {
                drawable = getDrawable(itemInfo.packageName, itemInfo.icon, appInfo);
            } catch (Throwable ignored) {
            }
        }
        if (drawable == null && itemInfo != null) {
            drawable = loadIconFromApk(itemInfo.packageName);
        }
        return drawable != null ? drawable : defaultIcon();
    }
    @Override public List<ApplicationInfo> getInstalledApplications(int flags) {
        java.util.ArrayList<ApplicationInfo> result = new java.util.ArrayList<>();
        for (PackageInfo pkg : getInstalledPackages(flags)) result.add(pkg.applicationInfo);
        return result;
    }
    @Override public List<PackageInfo> getInstalledPackages(int flags) {
        java.util.LinkedHashSet<String> names = new java.util.LinkedHashSet<>();
        names.add(packageName);
        for (MuplarServices.InstalledPackage pkg : MuplarServices.queryInstalledPackages()) {
            names.add(pkg.packageName);
        }
        java.util.ArrayList<PackageInfo> result = new java.util.ArrayList<>();
        for (String name : names) {
            try { result.add(getPackageInfo(name, flags)); }
            catch (NameNotFoundException ignored) { /* Stale or invalid registry entry. */ }
        }
        return result;
    }
    @Override public List<PackageInfo> getInstalledPackages(PackageInfoFlags flags) {
        return getInstalledPackages((int) flags.getValue());
    }
    @Override public List<ApplicationInfo> getInstalledApplications(ApplicationInfoFlags flags) {
        return getInstalledApplications((int) flags.getValue());
    }
    // No module-metadata provider or managed module packages are installed.
    @Override public List<android.content.pm.ModuleInfo> getInstalledModules(int flags) {
        return Collections.emptyList();
    }
    @Override public android.content.pm.ModuleInfo getModuleInfo(String name, int flags)
            throws NameNotFoundException { throw new NameNotFoundException(name); }

    @Override public String getInstallerPackageName(String packageName) { return null; }
    @Override public byte[] getInstantAppCookie() { return new byte[0]; }
    @Override public int getInstantAppCookieMaxBytes() { return 0; }
    @Override public InstrumentationInfo getInstrumentationInfo(ComponentName className, int flags)
            throws NameNotFoundException { throw new NameNotFoundException(); }
    @Override public Intent getLaunchIntentForPackage(String packageName) { return null; }
    @Override public Intent getLeanbackLaunchIntentForPackage(String packageName) { return null; }
    @Override public String getNameForUid(int uid) { return packageName; }
    @Override public int[] getPackageGids(String packageName) { return new int[0]; }
    @Override public int[] getPackageGids(String packageName, int flags) { return new int[0]; }
    @Override public PackageInfo getPackageInfo(VersionedPackage versionedPackage, int flags)
            throws NameNotFoundException {
        PackageInfo info = getPackageInfo(versionedPackage.getPackageName(), flags);
        long version = versionedPackage.getLongVersionCode();
        if (version != -1 && version != info.getLongVersionCode()) {
            throw new NameNotFoundException(versionedPackage.toString());
        }
        return info;
    }
    @Override public PackageInfo getPackageInfo(String packageName, PackageInfoFlags flags)
            throws NameNotFoundException {
        return getPackageInfo(packageName, (int) flags.getValue());
    }

    @Override public PackageInfo getPackageInfo(VersionedPackage versionedPackage, PackageInfoFlags flags)
            throws NameNotFoundException {
        return getPackageInfo(versionedPackage, (int) flags.getValue());
    }

    // Store serialized snapshots so callers cannot mutate cached metadata or certificates.
    // Flags are part of the key: an unsigned lookup must never satisfy a signer query.
    private final java.util.Map<String, byte[]> archiveCache =
        new java.util.LinkedHashMap<String, byte[]>(16, 0.75f, true) {
            @Override protected boolean removeEldestEntry(java.util.Map.Entry<String, byte[]> entry) {
                return size() > 64;
            }
        };

    @Override public PackageInfo getPackageInfo(String targetPackage, int flags)
            throws NameNotFoundException {
        String apk;
        boolean self = packageName.equals(targetPackage);
        if (self) {
            apk = applicationInfo.sourceDir;
        } else {
            MuplarServices.InstalledPackage pkg = MuplarServices.findInstalledPackage(targetPackage);
            if (pkg == null) throw new NameNotFoundException(targetPackage);
            apk = pkg.apk;
        }
        if (apk == null || apk.isEmpty()) throw new NameNotFoundException(targetPackage);
        java.io.File file = new java.io.File(apk);
        if (!file.isFile()) throw new NameNotFoundException(targetPackage);
        int parseFlags = flags | GET_META_DATA;
        if ((flags & (GET_SIGNATURES | GET_SIGNING_CERTIFICATES)) != 0) {
            parseFlags |= GET_SIGNATURES | GET_SIGNING_CERTIFICATES;
        }
        String key = apk + ":" + file.length() + ":" + file.lastModified() + ":" + parseFlags;
        PackageInfo info;
        synchronized (archiveCache) {
            byte[] snapshot = archiveCache.get(key);
            android.os.Parcel parcel = android.os.Parcel.obtain();
            try {
                if (snapshot == null) {
                    info = super.getPackageArchiveInfo(apk, parseFlags);
                    if (info == null || !targetPackage.equals(info.packageName)) {
                        throw new NameNotFoundException(targetPackage);
                    }
                    info.writeToParcel(parcel, 0);
                    snapshot = parcel.marshall();
                    archiveCache.put(key, snapshot);
                }
                parcel.unmarshall(snapshot, 0, snapshot.length);
                parcel.setDataPosition(0);
                info = PackageInfo.CREATOR.createFromParcel(parcel);
            } finally {
                parcel.recycle();
            }
        }
        // Validate even on cache hits: the registry is not an authority for APK identity.
        if (!targetPackage.equals(info.packageName)) throw new NameNotFoundException(targetPackage);
        if ((flags & GET_SIGNATURES) == 0) info.signatures = null;
        if ((flags & GET_SIGNING_CERTIFICATES) == 0) info.signingInfo = null;
        if ((flags & GET_META_DATA) == 0) {
            info.applicationInfo.metaData = null;
            clearMetadata(info.activities);
            clearMetadata(info.receivers);
            clearMetadata(info.services);
            clearMetadata(info.providers);
            clearMetadata(info.instrumentation);
            clearMetadata(info.permissions);
        }
        ApplicationInfo app = info.applicationInfo;
        app.sourceDir = apk;
        app.publicSourceDir = apk;
        if (self) {
            app.uid = applicationInfo.uid;
            app.dataDir = applicationInfo.dataDir;
            app.nativeLibraryDir = applicationInfo.nativeLibraryDir;
        }
        return info;
    }
    private static void clearMetadata(PackageItemInfo[] items) {
        if (items != null) for (PackageItemInfo item : items) item.metaData = null;
    }

    private final PackageInstaller packageInstaller = new android.content.pm.MuplarPackageInstaller();
    @Override public PackageInstaller getPackageInstaller() { return packageInstaller; }
    @Override public int getPackageUid(String packageName, int flags)
            throws NameNotFoundException { return applicationInfo.uid; }
    @Override public String[] getPackagesForUid(int uid) { return new String[] { packageName }; }
    @Override public List<PackageInfo> getPackagesHoldingPermissions(String[] permissions, int flags) {
        return Collections.emptyList();
    }
    @Override public PermissionGroupInfo getPermissionGroupInfo(String name, int flags)
            throws NameNotFoundException { throw new NameNotFoundException(); }
    @Override public PermissionInfo getPermissionInfo(String name, int flags)
            throws NameNotFoundException { throw new NameNotFoundException(); }
    @Override public int getPreferredActivities(List<IntentFilter> outFilters,
            List<ComponentName> outActivities, String packageName) { return 0; }
    @Override public List<PackageInfo> getPreferredPackages(int flags) {
        return Collections.emptyList();
    }
    @Override public ProviderInfo getProviderInfo(ComponentName component, int flags)
            throws NameNotFoundException { throw new NameNotFoundException(); }
    @Override public ActivityInfo getReceiverInfo(ComponentName component, int flags)
            throws NameNotFoundException { throw new NameNotFoundException(); }
    @Override public Resources getResourcesForActivity(ComponentName activity) {
        if (activity != null) {
            Resources res = getResourcesForPackage(activity.getPackageName(), null);
            if (res != null) return res;
        }
        return resources;
    }
    @Override public Resources getResourcesForApplication(ApplicationInfo app) {
        if (app != null) {
            Resources res = getResourcesForPackage(app.packageName, app);
            if (res != null) return res;
        }
        return resources;
    }
    @Override public Resources getResourcesForApplication(String appPackageName)
            throws NameNotFoundException {
        if (packageName.equals(appPackageName)) return resources;
        Resources res = getResourcesForPackage(appPackageName, null);
        if (res != null && res != resources) return res;
        for (MuplarServices.InstalledPackage pkg : MuplarServices.queryInstalledPackages()) {
            if (appPackageName != null && appPackageName.equals(pkg.packageName)) {
                return res != null ? res : resources;
            }
        }
        throw new NameNotFoundException(appPackageName);
    }
    @Override public ServiceInfo getServiceInfo(ComponentName component, int flags)
            throws NameNotFoundException {
        if (component == null) throw new NullPointerException("component");
        List<ResolveInfo> result = queryIntentServices(new Intent().setComponent(component), flags);
        if (result.isEmpty()) throw new NameNotFoundException(component.flattenToShortString());
        return result.get(0).serviceInfo;
    }
    @Override public ServiceInfo getServiceInfo(ComponentName component, ComponentInfoFlags flags)
            throws NameNotFoundException {
        return getServiceInfo(component, (int) flags.getValue());
    }
    @Override public List<SharedLibraryInfo> getSharedLibraries(int flags) {
        return Collections.emptyList();
    }
    @Override public FeatureInfo[] getSystemAvailableFeatures() { return new FeatureInfo[0]; }
    @Override public String[] getSystemSharedLibraryNames() { return new String[0]; }
    @Override public CharSequence getText(String packageName, int resId, ApplicationInfo appInfo) {
        try { return resources.getText(resId); } catch (Throwable ignored) { return null; }
    }
    @Override public Drawable getUserBadgedDrawableForDensity(Drawable drawable,
            UserHandle user, Rect badgeLocation, int badgeDensity) { return drawable; }
    @Override public Drawable getUserBadgedIcon(Drawable icon, UserHandle user) { return icon; }
    @Override public CharSequence getUserBadgedLabel(CharSequence label, UserHandle user) {
        return label;
    }
    @Override public XmlResourceParser getXml(String packageName, int resId,
            ApplicationInfo appInfo) {
        try { return resources.getXml(resId); } catch (Throwable ignored) { return null; }
    }
    @Override public boolean hasSystemFeature(String name) { return false; }
    @Override public boolean hasSystemFeature(String name, int version) { return false; }
    @Override public boolean isInstantApp() { return false; }
    @Override public boolean isInstantApp(String packageName) { return false; }
    @Override public boolean isPermissionRevokedByPolicy(String permName, String pkgName) {
        return false;
    }
    @Override public boolean isSafeMode() { return false; }
    @Override public List<ResolveInfo> queryBroadcastReceivers(Intent intent, int flags) {
        return Collections.emptyList();
    }
    @Override public List<ProviderInfo> queryContentProviders(String processName, int uid, int flags) {
        return Collections.emptyList();
    }
    @Override public List<InstrumentationInfo> queryInstrumentation(String targetPackage, int flags) {
        return Collections.emptyList();
    }
    @Override public List<ResolveInfo> queryIntentActivities(Intent intent, int flags) {
        java.util.ArrayList<ResolveInfo> result =
            new java.util.ArrayList<ResolveInfo>();
        for (MuplarServices.InstalledPackage pkg :
                MuplarServices.queryInstalledPackages()) {
            if (pkg.activity != null && !pkg.activity.isEmpty()) {
                result.add(createResolveInfo(pkg));
            }
        }
        if (result.isEmpty()) {
            result.add(createResolveInfo());
        }
        System.out.println("[Muplar/ART] PackageManager.queryIntentActivities count="
            + result.size());
        return result;
    }
    @Override public List<ResolveInfo> queryIntentActivities(Intent intent, ResolveInfoFlags flags) {
        return queryIntentActivities(intent, flags != null ? (int) flags.getValue() : 0);
    }
    @Override public List<ResolveInfo> queryIntentActivityOptions(ComponentName caller,
            Intent[] specifics, Intent intent, int flags) { return Collections.emptyList(); }
    @Override public List<ResolveInfo> queryIntentContentProviders(Intent intent, int flags) {
        return Collections.emptyList();
    }
    @Override public List<ResolveInfo> queryIntentContentProviders(Intent intent, ResolveInfoFlags flags) {
        return Collections.emptyList();
    }
    @Override public List<ResolveInfo> queryIntentServices(Intent intent, int flags) {
        return serviceResolver.query(intent, flags);
    }
    @Override public List<ResolveInfo> queryIntentServices(Intent intent, ResolveInfoFlags flags) {
        return queryIntentServices(intent, flags != null ? (int) flags.getValue() : 0);
    }
    @Override public List<PermissionInfo> queryPermissionsByGroup(String group, int flags) {
        return Collections.emptyList();
    }
    @Override public void removePackageFromPreferred(String packageName) {}
    @Override public void removePermission(String name) {}
    @Override public ResolveInfo resolveActivity(Intent intent, int flags) {
        return createResolveInfo();
    }
    @Override public ResolveInfo resolveActivity(Intent intent, ResolveInfoFlags flags) {
        return resolveActivity(intent, flags != null ? (int) flags.getValue() : 0);
    }
    @Override public ResolveInfo resolveService(Intent intent, int flags) {
        List<ResolveInfo> result = queryIntentServices(intent, flags);
        return result.isEmpty() ? null : result.get(0);
    }
    @Override public ResolveInfo resolveService(Intent intent, ResolveInfoFlags flags) {
        return resolveService(intent, flags != null ? (int) flags.getValue() : 0);
    }
    @Override public ProviderInfo resolveContentProvider(String name, int flags) { return null; }
    @Override public Property getProperty(String propertyName,
            ComponentName componentName) throws NameNotFoundException {
        throw new NameNotFoundException(propertyName);
    }
    @Override public Property getProperty(String propertyName,
            String packageName) throws NameNotFoundException {
        throw new NameNotFoundException(propertyName);
    }
    @Override public void setApplicationCategoryHint(String packageName, int categoryHint) {}
    @Override public void setApplicationEnabledSetting(String packageName, int newState, int flags) {}
    @Override public void setComponentEnabledSetting(ComponentName componentName, int newState, int flags) {}
    @Override public void setInstallerPackageName(String targetPackage, String installerPackageName) {}
    @Override public void updateInstantAppCookie(byte[] cookie) {}
    @Override public void verifyPendingInstall(int id, int verificationCode) {}

    private ResolveInfo createResolveInfo() {
        ActivityInfo activity = new ActivityInfo();
        activity.packageName = packageName;
        activity.name = packageName + ".Launcher";
        activity.applicationInfo = applicationInfo;
        activity.enabled = true;
        activity.exported = true;

        ResolveInfo info = new ResolveInfo();
        info.activityInfo = activity;
        return info;
    }

    private ResolveInfo createResolveInfo(MuplarServices.InstalledPackage pkg) {
        ResolveInfo info = new ResolveInfo();
        info.activityInfo = createActivityInfo(pkg);
        if (pkg.label != null && !pkg.label.isEmpty())
            info.nonLocalizedLabel = pkg.label;
        return info;
    }

    private ActivityInfo createActivityInfo(MuplarServices.InstalledPackage pkg) {
        ActivityInfo activity = new ActivityInfo();
        activity.packageName = pkg.packageName;
        activity.name = pkg.activity;
        activity.processName = pkg.packageName;
        activity.applicationInfo = createApplicationInfo(pkg);
        activity.enabled = true;
        activity.exported = true;
        activity.icon = pkg.icon;
        if (pkg.label != null && !pkg.label.isEmpty())
            activity.nonLocalizedLabel = pkg.label;
        return activity;
    }

    private ApplicationInfo createApplicationInfo(
            MuplarServices.InstalledPackage pkg) {
        ApplicationInfo info = new ApplicationInfo();
        info.packageName = pkg.packageName;
        info.processName = pkg.packageName;
        info.sourceDir = pkg.apk;
        info.publicSourceDir = pkg.apk;
        info.uid = applicationInfo != null ? applicationInfo.uid : 10000;
        info.targetSdkVersion = 35;
        info.icon = pkg.icon;
        if (pkg.label != null && !pkg.label.isEmpty())
            info.nonLocalizedLabel = pkg.label;
        return info;
    }

    private static Drawable defaultIcon() {
        return new ColorDrawable(Color.rgb(33, 150, 243));
    }
}
