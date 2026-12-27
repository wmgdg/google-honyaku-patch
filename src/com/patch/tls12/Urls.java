package com.patch.tls12;

import java.util.Locale;

/** アプリ内の平文 http:// の Google 宛 URL を https:// に引き上げる。 */
public final class Urls {
    private static final String[] HOSTS = {
        "translate.google.com",
        "clients1.google.com",
        "www.google.com",
        "inputtools.google.com",
        "csi.gstatic.com",
    };

    private Urls() {
    }

    public static String upgrade(String url) {
        if (url == null || !url.regionMatches(true, 0, "http://", 0, 7)) {
            return url;
        }
        int end = 7;
        while (end < url.length() && "/?#".indexOf(url.charAt(end)) < 0) {
            end++;
        }
        String authority = url.substring(7, end).toLowerCase(Locale.US);
        if (authority.endsWith(":80")) {
            authority = authority.substring(0, authority.length() - 3);
        }
        for (int i = 0; i < HOSTS.length; i++) {
            if (HOSTS[i].equals(authority)) {
                return "https://" + authority + url.substring(end);
            }
        }
        return url;
    }
}
