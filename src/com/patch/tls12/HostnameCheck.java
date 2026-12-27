package com.patch.tls12;

import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;

/** subjectAltName(dNSName) によるホスト名検証。 */
final class HostnameCheck {
    private HostnameCheck() {
    }

    static void verify(String host, X509Certificate cert) throws CertificateException {
        String h = host.toLowerCase(Locale.US);
        Collection<List<?>> names = cert.getSubjectAlternativeNames();
        if (names != null) {
            for (Iterator<List<?>> it = names.iterator(); it.hasNext();) {
                List<?> san = it.next();
                if (((Integer) san.get(0)).intValue() == 2
                        && matches(h, ((String) san.get(1)).toLowerCase(Locale.US))) {
                    return;
                }
            }
        }
        throw new CertificateException("hostname mismatch: " + host);
    }

    private static boolean matches(String host, String pattern) {
        if (!pattern.startsWith("*.")) {
            return host.equals(pattern);
        }
        String suffix = pattern.substring(1);
        if (suffix.indexOf('.', 1) < 0 || !host.endsWith(suffix)) {
            return false;
        }
        String label = host.substring(0, host.length() - suffix.length());
        return label.length() > 0 && label.indexOf('.') < 0;
    }
}
