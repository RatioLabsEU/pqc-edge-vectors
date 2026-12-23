// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
// E5 · Bouncy Castle adapter (JCA, provider "BC").
// Usage: java -cp bcprov.jar:. ImpBouncyCastle <vectors.txt>    (every service is requested from "BC")
// Import: KeyFactory("ML-KEM" or "ML-DSA", "BC").generatePrivate(PKCS8EncodedKeySpec).
// Public key: getPublicKey().getPublicData() of the Bouncy Castle key classes. Use: javax.crypto.KEM for ML-KEM, and
// Signature("ML-DSA") for ML-DSA (empty context); public keys from raw bytes through a SubjectPublicKeyInfo.
// Output format: see common.h. With the environment variable E5_VERBOSE set, the exception behind each refusal
// (at import, at decapsulation, at signing) is printed to stderr.
import java.io.ByteArrayOutputStream;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import javax.crypto.KEM;
import javax.crypto.SecretKey;

public class ImpBouncyCastle
{
    static final String provider = "BC";
    static final boolean VERBOSE = System.getenv("E5_VERBOSE") != null;   // print why an import or a use failed
    static String where = "";

    static void why(String step, Exception x)
    {
        if (VERBOSE) System.err.println(where + " " + step + ": " + x);
    }
    static final byte[] MESSAGE = "E5 use test: fixed message".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    static final HexFormat HEX = HexFormat.of();

    static KeyFactory keyFactory(String family) throws Exception
    {
        return KeyFactory.getInstance(family, provider);
    }

    static byte[] der(int tag, byte[] body)
    {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(tag);
        int n = body.length;
        if (n < 128) o.write(n);
        else if (n < 256) { o.write(0x81); o.write(n); }
        else { o.write(0x82); o.write(n >> 8); o.write(n & 0xff); }
        o.writeBytes(body);
        return o.toByteArray();
    }

    static PublicKey publicFromRaw(String ps, byte[] pk) throws Exception
    {
        int arc = ps.startsWith("ML-KEM") ? 4 : 3;
        int last = switch (ps) {
            case "ML-KEM-512" -> 1; case "ML-KEM-768" -> 2; case "ML-KEM-1024" -> 3;
            case "ML-DSA-44" -> 17; case "ML-DSA-65" -> 18; case "ML-DSA-87" -> 19;
            default -> throw new IllegalArgumentException(ps);
        };
        byte[] oid = {0x06, 0x09, 0x60, (byte)0x86, 0x48, 0x01, 0x65, 0x03, 0x04, (byte)arc, (byte)last};
        byte[] bits = new byte[pk.length + 1];
        System.arraycopy(pk, 0, bits, 1, pk.length);
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.writeBytes(der(0x30, oid));
        body.writeBytes(der(0x03, bits));
        return keyFactory(ps.substring(0, 6)).generatePublic(new X509EncodedKeySpec(der(0x30, body.toByteArray())));
    }

    static byte[] ownPublic(PrivateKey k)
    {
        try
        {
            Method gp = k.getClass().getMethod("getPublicKey");
            Object pub = gp.invoke(k);
            Method gd = pub.getClass().getMethod("getPublicData");
            return (byte[])gd.invoke(pub);
        }
        catch (Exception e)
        {
            return null;
        }
    }

    static String kemRoundtrip(String ps, PrivateKey k, byte[] pk)
    {
        KEM kem;
        KEM.Encapsulated e;
        try
        {
            kem = KEM.getInstance("ML-KEM", provider);
            e = kem.newEncapsulator(publicFromRaw(ps, pk)).encapsulate();
        }
        catch (Exception x)
        {
            return "encfail";
        }
        try
        {
            SecretKey s = kem.newDecapsulator(k).decapsulate(e.encapsulation());
            return Arrays.equals(s.getEncoded(), e.key().getEncoded()) ? "ok" : "mismatch";
        }
        catch (Exception x)
        {
            why("decapsulation", x);
            return "refused";
        }
    }

    static Signature signature() throws Exception
    {
        return Signature.getInstance("ML-DSA", provider);
    }

    static String verify(String ps, byte[] pk, byte[] sig)
    {
        PublicKey pub;
        try
        {
            pub = publicFromRaw(ps, pk);
        }
        catch (Exception x)
        {
            return "pkfail";
        }
        try
        {
            Signature v = signature();
            v.initVerify(pub);
            v.update(MESSAGE);
            return v.verify(sig) ? "ok" : "bad";
        }
        catch (Exception x)
        {
            return "bad";
        }
    }

    static void addCandidate(List<String> labels, List<byte[]> keys, String label, byte[] pk)
    {
        if (pk == null || pk.length == 0) return;
        for (int i = 0; i < keys.size(); i++)
        {
            if (Arrays.equals(keys.get(i), pk))
            {
                labels.set(i, labels.get(i) + "+" + label);
                return;
            }
        }
        labels.add(label);
        keys.add(pk);
    }

    public static void main(String[] a) throws Exception
    {
        Provider p = (Provider)Class.forName("org.bouncycastle.jce.provider.BouncyCastleProvider")
            .getDeclaredConstructor().newInstance();
        Security.addProvider(p);
        System.err.println("provider: " + p.getName() + " " + p.getVersionStr());
        System.err.println("java: " + System.getProperty("java.vendor") + " " + System.getProperty("java.runtime.version"));
        for (String fam : new String[]{"ML-KEM", "ML-DSA"})
        {
            try
            {
                System.err.println("KeyFactory " + fam + ": " + keyFactory(fam).getProvider().getName());
                System.err.println(fam.equals("ML-KEM")
                    ? "KEM ML-KEM: " + KEM.getInstance(fam, provider).getAlgorithm() + " from " + provider
                    : "Signature ML-DSA: " + signature().getProvider().getName());
            }
            catch (Exception x)
            {
                System.err.println(fam + ": not available (" + x + ")");
            }
        }
        for (String line : Files.readAllLines(Paths.get(a[0])))
        {
            String[] c = line.split("\\|", -1);
            if (c.length < 10) continue;
            String ps = c[0];
            boolean kem = ps.startsWith("ML-KEM");
            StringBuilder out = new StringBuilder(ps + "|" + c[1] + "|");
            PrivateKey k;
            KeyFactory kf;
            try
            {
                kf = keyFactory(kem ? "ML-KEM" : "ML-DSA");
            }
            catch (NoSuchAlgorithmException x)
            {
                System.out.println(out + "N||");
                continue;
            }
            where = ps + "|" + c[1];
            try
            {
                k = kf.generatePrivate(new PKCS8EncodedKeySpec(HEX.parseHex(c[3])));
            }
            catch (Exception x)
            {
                why("import", x);
                System.out.println(out + "R||");
                continue;
            }
            if (k == null)
            {
                System.out.println(out + "R||");
                continue;
            }
            byte[] own = ownPublic(k);
            out.append(own != null ? "P|" + HEX.formatHex(own) : "L|").append("|");
            List<String> labels = new ArrayList<>();
            List<byte[]> keys = new ArrayList<>();
            if (own != null) addCandidate(labels, keys, "own", own);
            addCandidate(labels, keys, "seed", HEX.parseHex(c[4]));
            addCandidate(labels, keys, "exp", HEX.parseHex(c[5]));
            if (c[4].isEmpty() && c[5].isEmpty()) addCandidate(labels, keys, "base", HEX.parseHex(c[6]));
            addCandidate(labels, keys, "control", HEX.parseHex(c[7]));
            List<String> use = new ArrayList<>();
            if (kem)
            {
                for (int i = 0; i < keys.size(); i++) use.add(labels.get(i) + ":" + kemRoundtrip(ps, k, keys.get(i)));
            }
            else
            {
                byte[] sig = null;
                try
                {
                    Signature s = signature();
                    s.initSign(k);
                    s.update(MESSAGE);
                    sig = s.sign();
                }
                catch (Exception x)
                {
                    why("signing", x);
                    sig = null;
                }
                if (sig == null) use.add("sign:refused");
                else
                {
                    use.add("sign:ok");
                    for (int i = 0; i < keys.size(); i++) use.add(labels.get(i) + ":" + verify(ps, keys.get(i), sig));
                }
            }
            System.out.println(out + String.join(",", use));
        }
    }
}
