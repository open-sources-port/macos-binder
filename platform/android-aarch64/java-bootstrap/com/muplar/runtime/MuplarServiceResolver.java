package com.muplar.runtime;

import android.content.ComponentName;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.pm.ServiceInfo;
import android.content.res.Resources;
import android.content.res.XmlResourceParser;
import android.os.PatternMatcher;
import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.xmlpull.v1.XmlPullParser;

/** Manifest-backed service intent matching; this does not execute a service. */
final class MuplarServiceResolver {
    private static final String NS = "http://schemas.android.com/apk/res/android";
    private final MuplarPackageManager manager;
    private final Map<String, Map<String, List<IntentFilter>>> cache =
        new LinkedHashMap<String, Map<String, List<IntentFilter>>>(16, 0.75f, true) {
            @Override protected boolean removeEldestEntry(
                    Map.Entry<String, Map<String, List<IntentFilter>>> entry) { return size() > 32; }
        };

    MuplarServiceResolver(MuplarPackageManager manager) { this.manager = manager; }

    List<ResolveInfo> query(Intent requested, int flags) {
        if (requested == null) throw new NullPointerException("intent");
        Intent intent = requested.getSelector() != null ? requested.getSelector() : requested;
        ComponentName component = intent.getComponent();
        List<PackageInfo> packages;
        String target = component != null ? component.getPackageName() : intent.getPackage();
        // ResolveInfo flags and PackageInfo flags reuse bits: for example,
        // GET_RESOLVED_FILTER is GET_SIGNATURES in the archive-parser API.
        int packageFlags = PackageManager.GET_SERVICES | (flags &
            (PackageManager.GET_META_DATA | PackageManager.GET_SHARED_LIBRARY_FILES |
             PackageManager.MATCH_DISABLED_COMPONENTS | PackageManager.MATCH_DISABLED_UNTIL_USED_COMPONENTS |
             PackageManager.MATCH_DIRECT_BOOT_AWARE | PackageManager.MATCH_DIRECT_BOOT_UNAWARE));
        if (target != null) {
            try { packages = Collections.singletonList(manager.getPackageInfo(target, packageFlags)); }
            catch (PackageManager.NameNotFoundException e) { return Collections.emptyList(); }
        } else {
            packages = manager.getInstalledPackages(packageFlags);
        }
        List<ResolveInfo> result = new ArrayList<>();
        for (PackageInfo pkg : packages) {
            if (pkg.services == null) continue;
            if ((flags & PackageManager.MATCH_SYSTEM_ONLY) != 0 &&
                    (pkg.applicationInfo.flags & android.content.pm.ApplicationInfo.FLAG_SYSTEM) == 0) continue;
            Map<String, List<IntentFilter>> filters = component == null ? filters(pkg) : null;
            for (ServiceInfo service : pkg.services) {
                if ((flags & PackageManager.MATCH_DISABLED_COMPONENTS) == 0 &&
                        (!service.enabled || !service.applicationInfo.enabled)) continue;
                if (component != null) {
                    if (!normalize(pkg.packageName, component.getClassName()).equals(service.name)) continue;
                    ResolveInfo resolved = new ResolveInfo();
                    resolved.serviceInfo = service;
                    result.add(resolved);
                    continue;
                }
                List<IntentFilter> declared = filters.get(service.name);
                if (declared == null) continue;
                IntentFilter best = null;
                int match = IntentFilter.NO_MATCH_ACTION;
                for (IntentFilter filter : declared) {
                    if ((flags & PackageManager.MATCH_DEFAULT_ONLY) != 0 &&
                            !filter.hasCategory(Intent.CATEGORY_DEFAULT)) continue;
                    int value = filter.match(intent.getAction(), intent.getType(), intent.getScheme(),
                        intent.getData(), intent.getCategories(), "MuplarServiceResolver");
                    if (value >= 0 && (best == null || filter.getPriority() > best.getPriority() ||
                            (filter.getPriority() == best.getPriority() && value > match))) {
                        best = filter;
                        match = value;
                    }
                }
                if (best != null) {
                    ResolveInfo resolved = new ResolveInfo();
                    resolved.serviceInfo = service;
                    resolved.priority = best.getPriority();
                    resolved.match = match;
                    resolved.isDefault = best.hasCategory(Intent.CATEGORY_DEFAULT);
                    if ((flags & PackageManager.GET_RESOLVED_FILTER) != 0) {
                        resolved.filter = new IntentFilter(best);
                    }
                    result.add(resolved);
                }
            }
        }
        Collections.sort(result, new Comparator<ResolveInfo>() {
            @Override public int compare(ResolveInfo a, ResolveInfo b) {
                int value = Integer.compare(b.priority, a.priority);
                if (value == 0) value = Integer.compare(b.match, a.match);
                if (value == 0) value = a.serviceInfo.packageName.compareTo(b.serviceInfo.packageName);
                return value == 0 ? a.serviceInfo.name.compareTo(b.serviceInfo.name) : value;
            }
        });
        return result;
    }

    private Map<String, List<IntentFilter>> filters(PackageInfo pkg) {
        File apk = new File(pkg.applicationInfo.sourceDir);
        String key = apk.getPath() + ":" + apk.length() + ":" + apk.lastModified();
        synchronized (cache) {
            Map<String, List<IntentFilter>> stored = cache.get(key);
            if (stored != null) return stored;
        }
        Map<String, List<IntentFilter>> parsed = new HashMap<>();
        try {
            Resources resources = MuplarContext.createResources(apk.getPath());
            try (XmlResourceParser xml = resources.getAssets().openXmlResourceParser("AndroidManifest.xml")) {
                int appDepth = -1, serviceDepth = -1, filterDepth = -1;
                String service = null;
                IntentFilter filter = null;
                for (int event = xml.next(); event != XmlPullParser.END_DOCUMENT; event = xml.next()) {
                    if (event == XmlPullParser.END_TAG) {
                        if (xml.getDepth() == filterDepth) { filter = null; filterDepth = -1; }
                        if (xml.getDepth() == serviceDepth) { service = null; serviceDepth = -1; }
                        if (xml.getDepth() == appDepth) appDepth = -1;
                    }
                    if (event != XmlPullParser.START_TAG) continue;
                    String tag = xml.getName();
                    if ("application".equals(tag)) appDepth = xml.getDepth();
                    else if (appDepth >= 0 && xml.getDepth() == appDepth + 1 && "service".equals(tag)) {
                        service = normalize(pkg.packageName, string(resources, xml, "name"));
                        serviceDepth = xml.getDepth();
                    } else if (service != null && xml.getDepth() == serviceDepth + 1 && "intent-filter".equals(tag)) {
                        filter = new IntentFilter();
                        filterDepth = xml.getDepth();
                        int priorityResource = xml.getAttributeResourceValue(NS, "priority", 0);
                        filter.setPriority(priorityResource == 0 ? xml.getAttributeIntValue(NS, "priority", 0)
                            : resources.getInteger(priorityResource));
                        List<IntentFilter> list = parsed.get(service);
                        if (list == null) { list = new ArrayList<>(); parsed.put(service, list); }
                        list.add(filter);
                    } else if (filter != null && xml.getDepth() == filterDepth + 1) {
                        String name = xml.getAttributeValue(NS, "name");
                        if ("action".equals(tag) && name != null) filter.addAction(name);
                        else if ("category".equals(tag) && name != null) filter.addCategory(name);
                        else if ("data".equals(tag)) readData(filter, resources, xml);
                    }
                }
            }
        } catch (Exception error) {
            System.err.println("[Muplar/Service] manifest unavailable package=" + pkg.packageName + " error=" + error);
            return Collections.emptyMap();
        }
        synchronized (cache) { cache.put(key, parsed); }
        return parsed;
    }

    private static void readData(IntentFilter filter, Resources resources, XmlResourceParser xml) throws Exception {
        String mime = string(resources, xml, "mimeType");
        if (mime != null) filter.addDataType(mime);
        String scheme = string(resources, xml, "scheme");
        if (scheme != null) filter.addDataScheme(scheme);
        String host = string(resources, xml, "host");
        if (host != null) filter.addDataAuthority(host, string(resources, xml, "port"));
        addPattern(filter, resources, xml, "path", PatternMatcher.PATTERN_LITERAL, false);
        addPattern(filter, resources, xml, "pathPrefix", PatternMatcher.PATTERN_PREFIX, false);
        addPattern(filter, resources, xml, "pathPattern", PatternMatcher.PATTERN_SIMPLE_GLOB, false);
        addPattern(filter, resources, xml, "pathAdvancedPattern", PatternMatcher.PATTERN_ADVANCED_GLOB, false);
        addPattern(filter, resources, xml, "pathSuffix", PatternMatcher.PATTERN_SUFFIX, false);
        addPattern(filter, resources, xml, "ssp", PatternMatcher.PATTERN_LITERAL, true);
        addPattern(filter, resources, xml, "sspPrefix", PatternMatcher.PATTERN_PREFIX, true);
        addPattern(filter, resources, xml, "sspPattern", PatternMatcher.PATTERN_SIMPLE_GLOB, true);
    }

    private static void addPattern(IntentFilter filter, Resources resources, XmlResourceParser xml, String attribute,
                                   int type, boolean ssp) {
        String value = string(resources, xml, attribute);
        if (value != null) {
            if (ssp) filter.addDataSchemeSpecificPart(value, type);
            else filter.addDataPath(value, type);
        }
    }

    // Match the framework's resource-resolving reads for component names and
    // <data>. Action/category names deliberately retain their raw XML values.
    // Any invalid reference fails the complete parse, never a partial filter.
    private static String string(Resources resources, XmlResourceParser xml, String attribute) {
        int resource = xml.getAttributeResourceValue(NS, attribute, 0);
        return resource != 0 ? resources.getString(resource) : xml.getAttributeValue(NS, attribute);
    }

    static String normalize(String pkg, String name) {
        if (name == null || name.isEmpty()) return "";
        if (name.startsWith(".")) return pkg + name;
        return name.indexOf('.') < 0 ? pkg + "." + name : name;
    }
}
