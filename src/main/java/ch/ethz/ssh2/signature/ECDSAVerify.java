/*
 * Copyright (c) 2006-2013 Christian Plattner. All rights reserved.
 * Please refer to the LICENSE.txt for licensing details.
 */
package ch.ethz.ssh2.signature;

import java.io.IOException;
import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.SignatureException;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.EllipticCurve;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.InvalidParameterSpecException;
import java.security.AlgorithmParameters;

import ch.ethz.ssh2.log.Logger;
import ch.ethz.ssh2.packets.TypesReader;
import ch.ethz.ssh2.packets.TypesWriter;

/**
 * ECDSA signature verification and generation for SSH, implementing RFC 5656.
 * Supports the NIST curves nistp256, nistp384, and nistp521.
 *
 * @author ganymed-ssh2
 */
public class ECDSAVerify
{
	private static final Logger log = Logger.getLogger(ECDSAVerify.class);

	/** SSH key type for nistp256 */
	public static final String KEY_TYPE_ECDSA_256 = "ecdsa-sha2-nistp256";
	/** SSH key type for nistp384 */
	public static final String KEY_TYPE_ECDSA_384 = "ecdsa-sha2-nistp384";
	/** SSH key type for nistp521 */
	public static final String KEY_TYPE_ECDSA_521 = "ecdsa-sha2-nistp521";

	/**
	 * Returns the SSH key type string for the given curve name.
	 */
	public static String getSshKeyType(String curveName) throws IOException
	{
		if ("nistp256".equals(curveName))
			return KEY_TYPE_ECDSA_256;
		if ("nistp384".equals(curveName))
			return KEY_TYPE_ECDSA_384;
		if ("nistp521".equals(curveName))
			return KEY_TYPE_ECDSA_521;
		throw new IOException("Unknown ECDSA curve: " + curveName);
	}

	/**
	 * Returns the JCE curve name for the given SSH curve identifier.
	 */
	public static String getJceCurveName(String sshCurveName) throws IOException
	{
		if ("nistp256".equals(sshCurveName))
			return "secp256r1";
		if ("nistp384".equals(sshCurveName))
			return "secp384r1";
		if ("nistp521".equals(sshCurveName))
			return "secp521r1";
		throw new IOException("Unknown SSH ECDSA curve identifier: " + sshCurveName);
	}

	/**
	 * Returns the SSH curve identifier for the given SSH key type.
	 */
	public static String getCurveNameFromKeyType(String keyType) throws IOException
	{
		if (KEY_TYPE_ECDSA_256.equals(keyType))
			return "nistp256";
		if (KEY_TYPE_ECDSA_384.equals(keyType))
			return "nistp384";
		if (KEY_TYPE_ECDSA_521.equals(keyType))
			return "nistp521";
		throw new IOException("Not an ECDSA key type: " + keyType);
	}

	/**
	 * Returns the Java Signature algorithm name for the curve.
	 */
	public static String getSignatureAlgorithm(String curveName) throws IOException
	{
		if ("nistp256".equals(curveName))
			return "SHA256withECDSA";
		if ("nistp384".equals(curveName))
			return "SHA384withECDSA";
		if ("nistp521".equals(curveName))
			return "SHA512withECDSA";
		throw new IOException("Unknown ECDSA curve: " + curveName);
	}

	/**
	 * Returns true if the given key type string is an ECDSA key type.
	 */
	public static boolean isEcdsaKeyType(String keyType)
	{
		return KEY_TYPE_ECDSA_256.equals(keyType)
				|| KEY_TYPE_ECDSA_384.equals(keyType)
				|| KEY_TYPE_ECDSA_521.equals(keyType);
	}

	/**
	 * Gets the ECParameterSpec for the given SSH curve name using JCE.
	 */
	public static ECParameterSpec getParameterSpec(String curveName) throws IOException
	{
		String jceName = getJceCurveName(curveName);
		try
		{
			AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
			params.init(new ECGenParameterSpec(jceName));
			return params.getParameterSpec(ECParameterSpec.class);
		}
		catch (NoSuchAlgorithmException e)
		{
			throw new IOException("EC algorithm not available: " + e.getMessage(), e);
		}
		catch (InvalidParameterSpecException e)
		{
			throw new IOException("Invalid EC parameter spec for curve " + curveName + ": " + e.getMessage(), e);
		}
	}

	/**
	 * Decodes an SSH ECDSA public key from its wire format (RFC 5656 section 3.1).
	 * Wire format: string "ecdsa-sha2-[curve]", string curve-id, string Q (uncompressed point)
	 */
	public static ch.ethz.ssh2.signature.ECPublicKey decodeSSHECDSAPublicKey(byte[] key) throws IOException
	{
		TypesReader tr = new TypesReader(key);

		String keyType = tr.readString();
		if (!isEcdsaKeyType(keyType))
			throw new IOException("Not an ECDSA public key, got: " + keyType);

		String curveName = tr.readString();
		byte[] q = tr.readByteString();

		if (tr.remain() != 0)
			throw new IOException("Padding in ECDSA public key!");

		ECParameterSpec params = getParameterSpec(curveName);
		ECPoint w = decodeUncompressedPoint(q, params);

		return new ch.ethz.ssh2.signature.ECPublicKey(curveName, w, params);
	}

	/**
	 * Encodes an ECDSA public key to SSH wire format (RFC 5656 section 3.1).
	 */
	public static byte[] encodeSSHECDSAPublicKey(ch.ethz.ssh2.signature.ECPublicKey pk) throws IOException
	{
		TypesWriter tw = new TypesWriter();

		String keyType = getSshKeyType(pk.getCurveName());
		tw.writeString(keyType);
		tw.writeString(pk.getCurveName());

		byte[] q = encodeUncompressedPoint(pk.getW(), pk.getParams());
		tw.writeString(q, 0, q.length);

		return tw.getBytes();
	}

	/**
	 * Decodes an SSH ECDSA signature from its wire format (RFC 5656 section 3.1).
	 * Wire format: string "ecdsa-sha2-[curve]", string blob(mpint r, mpint s)
	 */
	public static ECSignature decodeSSHECDSASignature(byte[] sig) throws IOException
	{
		TypesReader tr = new TypesReader(sig);

		String sigType = tr.readString();
		if (!isEcdsaKeyType(sigType))
			throw new IOException("Not an ECDSA signature, got: " + sigType);

		byte[] blob = tr.readByteString();

		if (tr.remain() != 0)
			throw new IOException("Padding in ECDSA signature!");

		TypesReader blobReader = new TypesReader(blob);
		BigInteger r = blobReader.readMPINT();
		BigInteger s = blobReader.readMPINT();

		if (blobReader.remain() != 0)
			throw new IOException("Padding in ECDSA signature blob!");

		return new ECSignature(r, s);
	}

	/**
	 * Encodes an ECDSA signature to SSH wire format.
	 */
	public static byte[] encodeSSHECDSASignature(ECSignature sig, String curveName) throws IOException
	{
		TypesWriter tw = new TypesWriter();
		tw.writeString(getSshKeyType(curveName));

		TypesWriter blobWriter = new TypesWriter();
		blobWriter.writeMPInt(sig.getR());
		blobWriter.writeMPInt(sig.getS());

		byte[] blob = blobWriter.getBytes();
		tw.writeString(blob, 0, blob.length);

		return tw.getBytes();
	}

	/**
	 * Verifies an ECDSA signature over the given message using the given public key.
	 */
	public static boolean verifySignature(byte[] message, ECSignature sig,
			ch.ethz.ssh2.signature.ECPublicKey pk) throws IOException
	{
		try
		{
			String sigAlgo = getSignatureAlgorithm(pk.getCurveName());
			java.security.Signature jceSig = java.security.Signature.getInstance(sigAlgo);
			jceSig.initVerify(pk.toJavaKey());
			jceSig.update(message);

			/* Re-encode sig as DER for JCE */
			byte[] derSig = encodeDERSignature(sig.getR(), sig.getS());
			return jceSig.verify(derSig);
		}
		catch (NoSuchAlgorithmException e)
		{
			throw new IOException("ECDSA algorithm not available: " + e.getMessage(), e);
		}
		catch (InvalidKeyException e)
		{
			throw new IOException("Invalid ECDSA key: " + e.getMessage(), e);
		}
		catch (SignatureException e)
		{
			log.warning("ECDSA signature verification failed: " + e.getMessage());
			return false;
		}
		catch (Exception e)
		{
			throw new IOException("ECDSA verification error: " + e.getMessage(), e);
		}
	}

	/**
	 * Generates an ECDSA signature over the given message using the given private key.
	 */
	public static ECSignature generateSignature(byte[] message,
			ch.ethz.ssh2.signature.ECPrivateKey pk) throws IOException
	{
		try
		{
			String sigAlgo = getSignatureAlgorithm(pk.getCurveName());
			java.security.Signature jceSig = java.security.Signature.getInstance(sigAlgo);
			jceSig.initSign(pk.toJavaKey());
			jceSig.update(message);
			byte[] derSig = jceSig.sign();
			return decodeDERSignature(derSig);
		}
		catch (NoSuchAlgorithmException e)
		{
			throw new IOException("ECDSA algorithm not available: " + e.getMessage(), e);
		}
		catch (InvalidKeyException e)
		{
			throw new IOException("Invalid ECDSA key: " + e.getMessage(), e);
		}
		catch (SignatureException e)
		{
			throw new IOException("ECDSA signing failed: " + e.getMessage(), e);
		}
		catch (Exception e)
		{
			throw new IOException("ECDSA signing error: " + e.getMessage(), e);
		}
	}

	/**
	 * Decodes an uncompressed EC point (0x04 || X || Y) from SSH wire format.
	 */
	private static ECPoint decodeUncompressedPoint(byte[] encoded, ECParameterSpec params) throws IOException
	{
		if (encoded.length == 0 || encoded[0] != 0x04)
			throw new IOException("EC point is not in uncompressed format (expected 0x04 prefix)");

		int coordLen = (encoded.length - 1) / 2;
		if ((encoded.length - 1) % 2 != 0)
			throw new IOException("Invalid EC point length: " + encoded.length);

		byte[] x = new byte[coordLen];
		byte[] y = new byte[coordLen];
		System.arraycopy(encoded, 1, x, 0, coordLen);
		System.arraycopy(encoded, 1 + coordLen, y, 0, coordLen);

		return new ECPoint(new BigInteger(1, x), new BigInteger(1, y));
	}

	/**
	 * Encodes an EC point as uncompressed format: 0x04 || X || Y.
	 */
	private static byte[] encodeUncompressedPoint(ECPoint point, ECParameterSpec params) throws IOException
	{
		int fieldSize = (params.getCurve().getField().getFieldSize() + 7) / 8;

		byte[] xBytes = toFixedLengthBytes(point.getAffineX(), fieldSize);
		byte[] yBytes = toFixedLengthBytes(point.getAffineY(), fieldSize);

		byte[] encoded = new byte[1 + 2 * fieldSize];
		encoded[0] = 0x04;
		System.arraycopy(xBytes, 0, encoded, 1, fieldSize);
		System.arraycopy(yBytes, 0, encoded, 1 + fieldSize, fieldSize);

		return encoded;
	}

	/**
	 * Converts a BigInteger to a fixed-length unsigned byte array (big-endian), zero-padded.
	 */
	private static byte[] toFixedLengthBytes(BigInteger value, int length) throws IOException
	{
		byte[] raw = value.toByteArray();

		if (raw.length == length)
			return raw;

		if (raw.length > length)
		{
			/* Strip leading zero sign byte if present */
			if (raw[0] == 0 && raw.length == length + 1)
			{
				byte[] trimmed = new byte[length];
				System.arraycopy(raw, 1, trimmed, 0, length);
				return trimmed;
			}
			throw new IOException("BigInteger value too large for field size " + length);
		}

		/* Zero-pad on the left */
		byte[] padded = new byte[length];
		System.arraycopy(raw, 0, padded, length - raw.length, raw.length);
		return padded;
	}

	/**
	 * Encodes (r, s) as a DER-encoded ASN.1 SEQUENCE for use with JCE Signature.
	 */
	private static byte[] encodeDERSignature(BigInteger r, BigInteger s) throws IOException
	{
		byte[] rBytes = r.toByteArray();
		byte[] sBytes = s.toByteArray();

		int totalLen = 2 + rBytes.length + 2 + sBytes.length;
		byte[] der = new byte[2 + totalLen];
		int pos = 0;

		der[pos++] = 0x30; /* SEQUENCE */
		der[pos++] = (byte) totalLen;
		der[pos++] = 0x02; /* INTEGER */
		der[pos++] = (byte) rBytes.length;
		System.arraycopy(rBytes, 0, der, pos, rBytes.length);
		pos += rBytes.length;
		der[pos++] = 0x02; /* INTEGER */
		der[pos++] = (byte) sBytes.length;
		System.arraycopy(sBytes, 0, der, pos, sBytes.length);

		return der;
	}

	/**
	 * Decodes a DER-encoded ASN.1 SEQUENCE back to (r, s) BigIntegers.
	 */
	private static ECSignature decodeDERSignature(byte[] der) throws IOException
	{
		if (der.length < 6 || der[0] != 0x30)
			throw new IOException("Invalid DER ECDSA signature: missing SEQUENCE tag");

		int seqLen = der[1] & 0xff;
		int pos = 2;

		if (der[pos++] != 0x02)
			throw new IOException("Invalid DER ECDSA signature: missing INTEGER tag for r");

		int rLen = der[pos++] & 0xff;
		byte[] rBytes = new byte[rLen];
		System.arraycopy(der, pos, rBytes, 0, rLen);
		pos += rLen;

		if (der[pos++] != 0x02)
			throw new IOException("Invalid DER ECDSA signature: missing INTEGER tag for s");

		int sLen = der[pos++] & 0xff;
		byte[] sBytes = new byte[sLen];
		System.arraycopy(der, pos, sBytes, 0, sLen);

		BigInteger r = new BigInteger(1, rBytes);
		BigInteger s = new BigInteger(1, sBytes);

		return new ECSignature(r, s);
	}
}
