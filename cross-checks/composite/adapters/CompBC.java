// E8: Bouncy Castle (Java), composite signatures through the JCA interface of the BC provider. The raw public key is
// wrapped in a SubjectPublicKeyInfo with the OID of the algorithm; the context goes in a ContextParameterSpec.
// Usage: java CompBC <file written by to_text.py>     Output: algorithm|tcId|V, F, K (the key does not load) or N
// (not supported)
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jcajce.spec.ContextParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Hex;

public class CompBC
{
    public static void main(String[] a) throws Exception
    {
        Security.addProvider(new BouncyCastleProvider());
        for (String line : Files.readAllLines(Paths.get(a[0])))
        {
            String[] c = line.split("\\|", -1);
            String r;
            try
            {
                KeyFactory kf;
                Signature sig;
                try
                {
                    kf = KeyFactory.getInstance(c[1], "BC");
                    sig = Signature.getInstance(c[1], "BC");
                }
                catch (Exception e)
                {
                    System.out.println(c[0] + "|" + c[2] + "|N");
                    continue;
                }
                PublicKey pk;
                try
                {
                    byte[] spki = new SubjectPublicKeyInfo(new AlgorithmIdentifier(new ASN1ObjectIdentifier(c[1])),
                        Hex.decode(c[4])).getEncoded();
                    pk = kf.generatePublic(new X509EncodedKeySpec(spki));
                }
                catch (Exception e)
                {
                    System.out.println(c[0] + "|" + c[2] + "|K");
                    continue;
                }
                sig.initVerify(pk);
                byte[] ctx = Hex.decode(c[6]);
                if (ctx.length > 0)
                {
                    sig.setParameter(new ContextParameterSpec(ctx));
                }
                sig.update(Hex.decode(c[5]));
                r = sig.verify(Hex.decode(c[7])) ? "V" : "F";
            }
            catch (Exception e)
            {
                r = "F";
            }
            System.out.println(c[0] + "|" + c[2] + "|" + r);
        }
    }
}
