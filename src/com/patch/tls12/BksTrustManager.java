package com.patch.tls12;

import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.List;

import javax.net.ssl.X509TrustManager;

/**
 * 内蔵 BKS-V1 のルート証明書だけを信頼する TrustManager。
 * 古い Android の CertPath 実装はクロス署名チェーンに弱いため、
 * 「信頼ルートに到達した時点で成功」とする経路検証を自前で行う。
 */
public final class BksTrustManager implements X509TrustManager {
    private static final String SERVER_AUTH = "1.3.6.1.5.5.7.3.1";
    private static final String ANY_EKU = "2.5.29.37.0";
    private static final String NAME_CONSTRAINTS = "2.5.29.30";

    private final X509Certificate[] anchors;

    public BksTrustManager(InputStream bks, char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore ks = KeyStore.getInstance("BKS");
        ks.load(bks, password);
        List<X509Certificate> list = new ArrayList<X509Certificate>();
        for (Enumeration<String> e = ks.aliases(); e.hasMoreElements();) {
            list.add((X509Certificate) ks.getCertificate(e.nextElement()));
        }
        if (list.isEmpty()) {
            throw new CertificateException("empty trust store");
        }
        anchors = list.toArray(new X509Certificate[list.size()]);
    }

    public int size() {
        return anchors.length;
    }

    public void checkServerTrusted(X509Certificate[] chain, String authType)
            throws CertificateException {
        if (chain == null || chain.length == 0) {
            throw new CertificateException("empty chain");
        }
        List<?> eku = chain[0].getExtendedKeyUsage();
        if (eku != null && !eku.contains(SERVER_AUTH) && !eku.contains(ANY_EKU)) {
            throw new CertificateException("leaf is not a server certificate");
        }
        X509Certificate current = chain[0];
        current.checkValidity();
        for (int depth = 0; depth <= chain.length; depth++) {
            if (reachesAnchor(current)) {
                return;
            }
            X509Certificate issuer = findIssuer(current, chain, depth);
            if (issuer == null) {
                break;
            }
            current = issuer;
        }
        throw new CertificateException("untrusted chain: " + chain[0].getSubjectX500Principal());
    }

    private boolean reachesAnchor(X509Certificate cert) {
        for (int i = 0; i < anchors.length; i++) {
            X509Certificate a = anchors[i];
            if (a.getSubjectX500Principal().equals(cert.getSubjectX500Principal())
                    && Arrays.equals(a.getPublicKey().getEncoded(), cert.getPublicKey().getEncoded())) {
                return true;
            }
            if (a.getSubjectX500Principal().equals(cert.getIssuerX500Principal()) && signedBy(cert, a)) {
                return true;
            }
        }
        return false;
    }

    private X509Certificate findIssuer(X509Certificate cert, X509Certificate[] chain, int depth) {
        for (int i = 1; i < chain.length; i++) {
            X509Certificate c = chain[i];
            if (!c.getSubjectX500Principal().equals(cert.getIssuerX500Principal())) {
                continue;
            }
            boolean[] usage = c.getKeyUsage();
            if (c.getBasicConstraints() < depth || (usage != null && !usage[5])) {
                continue;
            }
            // 名前制約は解釈できないので、安全側に倒して拒否する
            if (c.getExtensionValue(NAME_CONSTRAINTS) != null) {
                continue;
            }
            try {
                c.checkValidity();
            } catch (CertificateException e) {
                continue;
            }
            if (signedBy(cert, c)) {
                return c;
            }
        }
        return null;
    }

    private static boolean signedBy(X509Certificate cert, X509Certificate issuer) {
        try {
            cert.verify(issuer.getPublicKey());
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    public void checkClientTrusted(X509Certificate[] chain, String authType)
            throws CertificateException {
        throw new CertificateException("client auth not supported");
    }

    public X509Certificate[] getAcceptedIssuers() {
        return anchors.clone();
    }
}
