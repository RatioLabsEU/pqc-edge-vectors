// E15 adapter for Bouncy Castle (bcprov 1.87): XMSSSigner and XMSSMTSigner of org.bouncycastle.crypto.signers.
// The parameters are those of the parameter set under test (lookupByOID of its OID); the raw public key goes in with
// Builder.withPublicKey. An exception while building the key is "keyreject:<class>"; while verifying, "invalid:<class>".
// The same source is compiled against the main branch of Bouncy Castle by run_xmss.sh (bc-main).
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import java.io.BufferedReader;
import java.io.FileReader;
import org.bouncycastle.crypto.Signer;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.XMSSMTParameters;
import org.bouncycastle.crypto.params.XMSSMTPublicKeyParameters;
import org.bouncycastle.crypto.params.XMSSParameters;
import org.bouncycastle.crypto.params.XMSSPublicKeyParameters;
import org.bouncycastle.crypto.signers.XMSSMTSigner;
import org.bouncycastle.crypto.signers.XMSSSigner;

public class XmssBc {
    static byte[] unhex(String s) {
        if (s.equals("-")) return new byte[0];
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return b;
    }

    public static void main(String[] a) throws Exception {
        BufferedReader r = new BufferedReader(new FileReader(a[0]));
        String line;
        while ((line = r.readLine()) != null) {
            String[] t = line.trim().split(" ");
            if (t.length < 8) continue;
            boolean mt = t[2].equals("M");
            int oid = (int) Long.parseLong(t[3]);
            byte[] pk = unhex(t[5]), msg = unhex(t[6]), sig = unhex(t[7]);
            String st;
            AsymmetricKeyParameter key = null;
            Signer s = null;
            try {
                if (mt) {
                    XMSSMTParameters p = XMSSMTParameters.lookupByOID(oid);
                    if (p == null) { System.out.println(t[0] + " na:set"); continue; }
                    key = new XMSSMTPublicKeyParameters.Builder(p).withPublicKey(pk).build();
                    s = new XMSSMTSigner();
                } else {
                    XMSSParameters p = XMSSParameters.lookupByOID(oid);
                    if (p == null) { System.out.println(t[0] + " na:set"); continue; }
                    key = new XMSSPublicKeyParameters.Builder(p).withPublicKey(pk).build();
                    s = new XMSSSigner();
                }
            } catch (Throwable e) {
                System.out.println(t[0] + " keyreject:" + e.getClass().getSimpleName());
                continue;
            }
            try {
                s.init(false, key);
                s.update(msg, 0, msg.length);
                st = s.verifySignature(sig) ? "valid" : "invalid";
            } catch (Throwable e) {
                st = "invalid:" + e.getClass().getSimpleName();
            }
            System.out.println(t[0] + " " + st);
        }
    }
}
