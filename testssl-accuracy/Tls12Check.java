import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Provider;
import java.security.Security;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.StringJoiner;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/** Completes certificate-based TLS 1.2 handshakes using the requested signature schemes. */
public final class Tls12Check implements X509TrustManager {
    // Only used in a fresh measurement connection after a certificate error. No credentials are sent.
    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    public void checkClientTrusted(X509Certificate[] chain, String type) throws CertificateException {
        throw new CertificateException("client authentication is outside this diagnostic");
    }
    public void checkServerTrusted(X509Certificate[] chain, String type) throws CertificateException {
        if (chain == null || chain.length == 0) throw new CertificateException("empty server chain");
    }

    private static boolean certificateError(Throwable error) {
        for (Throwable e = error; e != null; e = e.getCause()) {
            String msg = String.valueOf(e.getMessage()).toLowerCase(Locale.ROOT);
            if (e instanceof CertificateException || msg.contains("pkix") || msg.contains("certificate")
                || msg.contains("subject alternative") || msg.contains("trust anchor")) return true;
        }
        return false;
    }
    private static String tlsName(String name) {
        return name.startsWith("SSL_") ? "TLS_" + name.substring(4) : name;
    }

    private static String httpStatus(SSLSocket tls, String authority) {
        if (authority.isEmpty()) return "-";
        try {
            if (!authority.matches("[A-Za-z0-9._:\\[\\]-]+")) throw new IllegalArgumentException("invalid Host");
            String req = "HEAD / HTTP/1.1\r\nHost: " + authority + "\r\nConnection: close\r\n\r\n";
            tls.getOutputStream().write(req.getBytes(StandardCharsets.US_ASCII));
            tls.getOutputStream().flush();
            InputStream in = tls.getInputStream();
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            for (int i = 0; i < 256; i++) {
                int b = in.read();
                if (b == -1 || b == 10) break;
                buffer.write(b);
            }
            String line = buffer.toString("US-ASCII").trim();
            return line.matches("HTTP/1\\.[01] [1-5][0-9]{2}( .*)?") ? line.substring(9, 12) : "NO_RESPONSE";
        } catch (Exception e) {
            return "NO_RESPONSE";
        }
    }

    private static SSLContext context(boolean alternate, boolean trusted) throws Exception {
        // JSSE reads this property once. Change only this short-lived diagnostic JVM.
        StringJoiner restrictions = new StringJoiner(", ");
        for (String entry : Security.getProperty("jdk.tls.disabledAlgorithms").split(",")) {
            String rule = entry.trim();
            if (!rule.equals("3DES_EDE_CBC") && !rule.equals("TLS_RSA_*")) {
                restrictions.add(rule);
            }
        }
        Security.setProperty("jdk.tls.disabledAlgorithms", restrictions.toString());
        if (alternate) {
            for (String type : new String[] {"org.bouncycastle.jce.provider.BouncyCastleProvider",
                                             "org.bouncycastle.jsse.provider.BouncyCastleJsseProvider"}) {
                Security.addProvider((Provider)Class.forName(type).getDeclaredConstructor().newInstance());
            }
        }
        SSLContext context = alternate ? SSLContext.getInstance("TLSv1.2", "BCJSSE")
                                       : SSLContext.getInstance("TLSv1.2");
        context.init(null, trusted ? null : new TrustManager[]{new Tls12Check()}, null);
        return context;
    }

    private static void check(String[] args, boolean alternate, boolean trusted) throws Exception {
        String ip = args[0];
        int port = Integer.parseInt(args[1]);
        String serverName = args[2];
        List<String> requested = Arrays.asList(args[3].split(","));
        SSLContext context = context(alternate, trusted);
        List<String> supported = Arrays.asList(context.getSupportedSSLParameters().getCipherSuites());
        List<String> offer = new ArrayList<>();
        for (String name : requested) {
            if (!name.matches("TLS_[A-Z0-9_]+_WITH_[A-Z0-9_]+")) throw new IllegalArgumentException("invalid TLS 1.2 suite");
            for (String local : supported) if (tlsName(local).equals(name)) { offer.add(local); break; }
        }
        if (offer.isEmpty()) throw new IllegalArgumentException("cipher unavailable in this Java runtime");
        String peer = serverName.isEmpty() ? ip : serverName;
        try (Socket tcp = new Socket()) {
            tcp.connect(new InetSocketAddress(InetAddress.getByName(ip), port), Integer.parseInt(args[4]));
            tcp.setSoTimeout(Integer.parseInt(args[5]));
            try (SSLSocket tls = (SSLSocket) context.getSocketFactory().createSocket(tcp, peer, port, true)) {
                SSLParameters params = tls.getSSLParameters();
                params.setProtocols(new String[] {"TLSv1.2"});
                String signal = "TLS_EMPTY_RENEGOTIATION_INFO_SCSV";
                // SCSV signals secure renegotiation. It cannot be negotiated as a cipher.
                boolean hasSignal = Arrays.asList(tls.getSupportedCipherSuites()).contains(signal);
                if (hasSignal) offer.add(signal);
                params.setCipherSuites(offer.toArray(new String[0]));
                if (trusted) params.setEndpointIdentificationAlgorithm("HTTPS");
                params.setServerNames(serverName.isEmpty() ? Collections.emptyList()
                    : Collections.singletonList(new SNIHostName(serverName)));
                tls.setSSLParameters(params);
                tls.startHandshake();
                SSLSession session = tls.getSession();
                String chosen = tlsName(session.getCipherSuite());
                if (!session.getProtocol().equals("TLSv1.2") || !requested.contains(chosen)) {
                    throw new IllegalStateException("negotiated protocol or cipher mismatch");
                }
                byte[] digest = MessageDigest.getInstance("SHA-256").digest(session.getPeerCertificates()[0].getEncoded());
                StringBuilder hex = new StringBuilder();
                for (byte b : digest) hex.append(String.format("%02x", b & 255));
                X509Certificate leaf = (X509Certificate)session.getPeerCertificates()[0];
                String issuer = leaf.getIssuerX500Principal().getName().replaceAll("[\\r\\n\\t]", " ");
                String key = leaf.getPublicKey().getAlgorithm();
                System.out.println((trusted ? "OK" : "UNTRUSTED") + "\t" + chosen + "\t" + hex + "\t"
                    + context.getProvider().getName() + "\t" + httpStatus(tls, args[6]) + "\t" + issuer + "\t" + key);
            }
        }
    }

    public static void main(String[] args) {
        if (args[0].equals("--list")) {
            for (int i = 0; i < (args[1].equals("alternate") ? 2 : 1); i++) {
                try {
                    for (String suite : context(i == 1, true).getSupportedSSLParameters().getCipherSuites())
                        System.out.println(tlsName(suite));
                } catch (Exception | LinkageError e) {
                    System.err.println(e.toString());
                }
            }
            return;
        }
        // Both JSSE providers read this client-side property during TLS initialization.
        if (args.length > 8 && !args[8].isEmpty()) System.setProperty("jdk.tls.client.SignatureSchemes", args[8]);
        for (int i = 0; i < (args[7].equals("alternate") ? 2 : 1); i++) {
            for (int attempt = 0; attempt < 2; attempt++) {
                try {
                    check(args, i == 1, attempt == 0);
                    return;
                } catch (Exception | LinkageError e) {
                    String message = (e.getClass().getSimpleName() + ": " + e.getMessage()).replaceAll("[\\r\\n\\t]", " ");
                    System.out.println("FAIL\t" + (i == 0 ? "JSSE" : "BCJSSE") + "\t" + message);
                    if (attempt > 0 || !certificateError(e)) break;
                }
            }
        }
        System.exit(1);
    }
}
