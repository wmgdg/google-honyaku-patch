package com.patch.tls12;

import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.CertificateRequest;
import org.bouncycastle.tls.CipherSuite;
import org.bouncycastle.tls.DefaultTlsClient;
import org.bouncycastle.tls.HashAlgorithm;
import org.bouncycastle.tls.NameType;
import org.bouncycastle.tls.ProtocolVersion;
import org.bouncycastle.tls.ServerName;
import org.bouncycastle.tls.SignatureAlgorithm;
import org.bouncycastle.tls.SignatureAndHashAlgorithm;
import org.bouncycastle.tls.TlsAuthentication;
import org.bouncycastle.tls.TlsClientProtocol;
import org.bouncycastle.tls.TlsCredentials;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.TlsServerCertificate;
import org.bouncycastle.tls.TlsUtils;
import org.bouncycastle.tls.crypto.TlsCertificate;
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.SocketException;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Vector;

import javax.net.ssl.HandshakeCompletedEvent;
import javax.net.ssl.HandshakeCompletedListener;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.X509TrustManager;

/** BouncyCastle の TlsClientProtocol を SSLSocket として見せるラッパー。 */
final class Tls12Socket extends SSLSocket {
    private static final SecureRandom RANDOM = new SecureRandom();

    // RSA のみ。サーバーに RSA 証明書チェーンを選ばせ、古い端末の EC 非対応を避ける
    static final int[] SUITES = {
        CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
    };

    private final Socket transport;
    private final X509TrustManager trust;
    private final boolean autoClose;
    private final Vector<HandshakeCompletedListener> listeners = new Vector<HandshakeCompletedListener>();
    private String host;
    private int port;
    private TlsClientProtocol protocol;
    private Tls12Session session;
    private volatile boolean closed;

    Tls12Socket(Socket transport, String host, int port, boolean autoClose, X509TrustManager trust) {
        this.transport = transport;
        this.host = host;
        this.port = port;
        this.autoClose = autoClose;
        this.trust = trust;
    }

    void setPeer(String host, int port) {
        this.host = host;
        this.port = port;
    }

    @Override
    public synchronized void startHandshake() throws IOException {
        if (closed) {
            throw new SocketException("socket closed");
        }
        if (protocol != null) {
            return;
        }
        if (host == null) {
            throw new IOException("peer host unknown");
        }
        TlsClientProtocol p = new TlsClientProtocol(transport.getInputStream(), transport.getOutputStream());
        Client client = new Client(host, trust);
        p.connect(client);
        protocol = p;
        session = new Tls12Session(host, port, client.peer, client.suite);
        for (int i = 0; i < listeners.size(); i++) {
            listeners.elementAt(i).handshakeCompleted(new HandshakeCompletedEvent(this, session));
        }
    }

    private static final class Client extends DefaultTlsClient {
        private final String host;
        private final X509TrustManager trust;
        X509Certificate[] peer;
        int suite;

        Client(String host, X509TrustManager trust) {
            super(new BcTlsCrypto(RANDOM));
            this.host = host;
            this.trust = trust;
        }

        @Override
        protected ProtocolVersion[] getSupportedVersions() {
            return ProtocolVersion.TLSv12.only();
        }

        @Override
        protected int[] getSupportedCipherSuites() {
            return TlsUtils.getSupportedCipherSuites(getCrypto(), SUITES);
        }

        @Override
        protected Vector getSupportedSignatureAlgorithms() {
            Vector<SignatureAndHashAlgorithm> v = new Vector<SignatureAndHashAlgorithm>();
            v.addElement(SignatureAndHashAlgorithm.rsa_pss_rsae_sha256);
            v.addElement(SignatureAndHashAlgorithm.rsa_pss_rsae_sha384);
            v.addElement(SignatureAndHashAlgorithm.rsa_pss_rsae_sha512);
            v.addElement(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha256, SignatureAlgorithm.rsa));
            v.addElement(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha384, SignatureAlgorithm.rsa));
            v.addElement(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha512, SignatureAlgorithm.rsa));
            return v;
        }

        @Override
        protected Vector getSNIServerNames() {
            try {
                Vector<ServerName> v = new Vector<ServerName>();
                v.addElement(new ServerName(NameType.host_name, host.getBytes("US-ASCII")));
                return v;
            } catch (java.io.UnsupportedEncodingException e) {
                throw new IllegalStateException(e.toString());
            }
        }

        @Override
        public void notifySelectedCipherSuite(int selected) {
            super.notifySelectedCipherSuite(selected);
            suite = selected;
        }

        public TlsAuthentication getAuthentication() {
            return new TlsAuthentication() {
                public void notifyServerCertificate(TlsServerCertificate server) throws IOException {
                    try {
                        TlsCertificate[] list = server.getCertificate().getCertificateList();
                        CertificateFactory cf = CertificateFactory.getInstance("X.509");
                        X509Certificate[] chain = new X509Certificate[list.length];
                        for (int i = 0; i < list.length; i++) {
                            chain[i] = (X509Certificate) cf.generateCertificate(
                                    new ByteArrayInputStream(list[i].getEncoded()));
                        }
                        trust.checkServerTrusted(chain, "ECDHE_RSA");
                        HostnameCheck.verify(host, chain[0]);
                        peer = chain;
                    } catch (Exception e) {
                        throw new TlsFatalAlert(AlertDescription.bad_certificate, e);
                    }
                }

                public TlsCredentials getClientCredentials(CertificateRequest request) {
                    return null;
                }
            };
        }
    }

    @Override
    public InputStream getInputStream() throws IOException {
        startHandshake();
        return protocol.getInputStream();
    }

    @Override
    public OutputStream getOutputStream() throws IOException {
        startHandshake();
        return protocol.getOutputStream();
    }

    @Override
    public SSLSession getSession() {
        try {
            startHandshake();
        } catch (IOException e) {
            return new Tls12Session(host, port, null, 0);
        }
        return session;
    }

    @Override
    public synchronized void close() throws IOException {
        if (closed) {
            return;
        }
        closed = true;
        if (!autoClose) {
            return;
        }
        try {
            if (protocol != null) {
                protocol.close();
            }
        } finally {
            transport.close();
        }
    }

    @Override public void connect(SocketAddress a) throws IOException { transport.connect(a); }
    @Override public void connect(SocketAddress a, int t) throws IOException { transport.connect(a, t); }
    @Override public void bind(SocketAddress a) throws IOException { transport.bind(a); }
    @Override public boolean isClosed() { return closed || transport.isClosed(); }
    @Override public boolean isConnected() { return transport.isConnected(); }
    @Override public boolean isBound() { return transport.isBound(); }
    @Override public boolean isInputShutdown() { return transport.isInputShutdown(); }
    @Override public boolean isOutputShutdown() { return transport.isOutputShutdown(); }
    @Override public void shutdownInput() throws IOException { transport.shutdownInput(); }
    @Override public void shutdownOutput() throws IOException { transport.shutdownOutput(); }
    @Override public InetAddress getInetAddress() { return transport.getInetAddress(); }
    @Override public InetAddress getLocalAddress() { return transport.getLocalAddress(); }
    @Override public int getPort() { return transport.getPort(); }
    @Override public int getLocalPort() { return transport.getLocalPort(); }
    @Override public SocketAddress getRemoteSocketAddress() { return transport.getRemoteSocketAddress(); }
    @Override public SocketAddress getLocalSocketAddress() { return transport.getLocalSocketAddress(); }
    @Override public void setSoTimeout(int t) throws SocketException { transport.setSoTimeout(t); }
    @Override public int getSoTimeout() throws SocketException { return transport.getSoTimeout(); }
    @Override public void setTcpNoDelay(boolean on) throws SocketException { transport.setTcpNoDelay(on); }
    @Override public boolean getTcpNoDelay() throws SocketException { return transport.getTcpNoDelay(); }
    @Override public void setSoLinger(boolean on, int l) throws SocketException { transport.setSoLinger(on, l); }
    @Override public int getSoLinger() throws SocketException { return transport.getSoLinger(); }
    @Override public void setKeepAlive(boolean on) throws SocketException { transport.setKeepAlive(on); }
    @Override public boolean getKeepAlive() throws SocketException { return transport.getKeepAlive(); }
    @Override public void setReuseAddress(boolean on) throws SocketException { transport.setReuseAddress(on); }
    @Override public boolean getReuseAddress() throws SocketException { return transport.getReuseAddress(); }
    @Override public void setReceiveBufferSize(int s) throws SocketException { transport.setReceiveBufferSize(s); }
    @Override public int getReceiveBufferSize() throws SocketException { return transport.getReceiveBufferSize(); }
    @Override public void setSendBufferSize(int s) throws SocketException { transport.setSendBufferSize(s); }
    @Override public int getSendBufferSize() throws SocketException { return transport.getSendBufferSize(); }

    @Override public String[] getSupportedCipherSuites() { return Tls12SocketFactory.suiteNames(); }
    @Override public String[] getEnabledCipherSuites() { return Tls12SocketFactory.suiteNames(); }
    @Override public void setEnabledCipherSuites(String[] s) { /* 固定 */ }
    @Override public String[] getSupportedProtocols() { return new String[] {"TLSv1.2"}; }
    @Override public String[] getEnabledProtocols() { return new String[] {"TLSv1.2"}; }
    @Override public void setEnabledProtocols(String[] p) { /* 固定 */ }
    @Override public void addHandshakeCompletedListener(HandshakeCompletedListener l) { listeners.addElement(l); }
    @Override public void removeHandshakeCompletedListener(HandshakeCompletedListener l) { listeners.removeElement(l); }
    @Override public void setUseClientMode(boolean mode) {
        if (!mode) {
            throw new IllegalArgumentException("client mode only");
        }
    }
    @Override public boolean getUseClientMode() { return true; }
    @Override public void setNeedClientAuth(boolean need) { /* client only */ }
    @Override public boolean getNeedClientAuth() { return false; }
    @Override public void setWantClientAuth(boolean want) { /* client only */ }
    @Override public boolean getWantClientAuth() { return false; }
    @Override public void setEnableSessionCreation(boolean flag) { /* 常に有効 */ }
    @Override public boolean getEnableSessionCreation() { return true; }
}
