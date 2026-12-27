import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.KeyStore;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Collection;

/** 引数: cacert.pem 出力先.bks */
public final class MakeBks {
    public static void main(String[] args) throws Exception {
        // BC 1.72 以降、BKS-V1 はこの指定がないと "BKS-V1 not found" になる
        System.setProperty("org.bouncycastle.bks.enable_v1", "true");
        Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
        InputStream in = new FileInputStream(args[0]);
        Collection<?> certs = CertificateFactory.getInstance("X.509").generateCertificates(in);
        in.close();

        KeyStore ks = KeyStore.getInstance("BKS-V1", "BC");
        ks.load(null, null);
        int n = 0;
        int skipped = 0;
        boolean gts = false;
        boolean isrg = false;
        for (Object o : certs) {
            X509Certificate c = (X509Certificate) o;
            // 古い端末は EC 鍵の証明書を読めないことがあるので RSA のみ
            if (!"RSA".equals(c.getPublicKey().getAlgorithm())) {
                skipped++;
                continue;
            }
            ks.setCertificateEntry("ca" + (n++), c);
            String subject = c.getSubjectX500Principal().getName();
            gts |= subject.contains("CN=GTS Root R1,");
            isrg |= subject.contains("CN=ISRG Root X1,");
        }
        if (!gts || !isrg) {
            throw new IllegalStateException("required roots missing: GTS R1=" + gts + " ISRG X1=" + isrg);
        }
        OutputStream out = new FileOutputStream(args[1]);
        ks.store(out, "changeit".toCharArray());
        out.close();
        System.out.println("BKS-V1: " + n + " RSA roots written, " + skipped + " non-RSA skipped");
    }
}
