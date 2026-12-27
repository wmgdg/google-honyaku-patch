package com.patch.tls12;

import org.apache.http.conn.ClientConnectionManager;
import org.apache.http.conn.scheme.PlainSocketFactory;
import org.apache.http.conn.scheme.Scheme;
import org.apache.http.conn.scheme.SchemeRegistry;
import org.apache.http.impl.client.DefaultHttpClient;
import org.apache.http.impl.conn.tsccm.ThreadSafeClientConnManager;

/** new DefaultHttpClient() の置き換え先。https だけ独自実装を使う。 */
public final class Tls12HttpClient extends DefaultHttpClient {
    public Tls12HttpClient() {
        super();
    }

    @Override
    protected ClientConnectionManager createClientConnectionManager() {
        SchemeRegistry registry = new SchemeRegistry();
        registry.register(new Scheme("http", PlainSocketFactory.getSocketFactory(), 80));
        registry.register(new Scheme("https", Tls12ApacheSocketFactory.get(), 443));
        return new ThreadSafeClientConnManager(getParams(), registry);
    }
}
