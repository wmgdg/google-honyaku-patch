package com.patch.tls12;

import java.security.Principal;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Hashtable;

import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;

final class Tls12Session implements SSLSession {
    private final String host;
    private final int port;
    private final X509Certificate[] chain;
    private final int suite;
    private final long created = System.currentTimeMillis();
    private final Hashtable<String, Object> values = new Hashtable<String, Object>();
    private boolean valid;

    Tls12Session(String host, int port, X509Certificate[] chain, int suite) {
        this.host = host;
        this.port = port;
        this.chain = chain;
        this.suite = suite;
        this.valid = chain != null;
    }

    public Certificate[] getPeerCertificates() throws SSLPeerUnverifiedException {
        if (chain == null) {
            throw new SSLPeerUnverifiedException("not verified");
        }
        return chain.clone();
    }

    @SuppressWarnings("removal") // SSLSession の必須メソッドなので実装は残す
    public javax.security.cert.X509Certificate[] getPeerCertificateChain() throws SSLPeerUnverifiedException {
        Certificate[] certs = getPeerCertificates();
        javax.security.cert.X509Certificate[] out = new javax.security.cert.X509Certificate[certs.length];
        try {
            for (int i = 0; i < certs.length; i++) {
                out[i] = javax.security.cert.X509Certificate.getInstance(certs[i].getEncoded());
            }
        } catch (Exception e) {
            throw new SSLPeerUnverifiedException(e.toString());
        }
        return out;
    }

    public Principal getPeerPrincipal() throws SSLPeerUnverifiedException {
        return ((X509Certificate) getPeerCertificates()[0]).getSubjectX500Principal();
    }

    public String getCipherSuite() { return Tls12SocketFactory.suiteName(suite); }
    public String getProtocol() { return "TLSv1.2"; }
    public String getPeerHost() { return host; }
    public int getPeerPort() { return port; }
    public byte[] getId() { return new byte[0]; }
    public long getCreationTime() { return created; }
    public long getLastAccessedTime() { return created; }
    public int getApplicationBufferSize() { return 16384; }
    public int getPacketBufferSize() { return 18437; }
    public Certificate[] getLocalCertificates() { return null; }
    public Principal getLocalPrincipal() { return null; }
    public SSLSessionContext getSessionContext() { return null; }
    public Object getValue(String name) { return values.get(name); }
    public String[] getValueNames() { return values.keySet().toArray(new String[0]); }
    public void putValue(String name, Object value) { values.put(name, value); }
    public void removeValue(String name) { values.remove(name); }
    public void invalidate() { valid = false; }
    public boolean isValid() { return valid; }
}
