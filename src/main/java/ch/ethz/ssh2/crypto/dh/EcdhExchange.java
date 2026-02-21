/*
 * Copyright (c) 2006-2013 Christian Plattner. All rights reserved.
 * Please refer to the LICENSE.txt for licensing details.
 */
package ch.ethz.ssh2.crypto.dh;

import java.io.IOException;
import java.math.BigInteger;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.util.Arrays;
import javax.crypto.KeyAgreement;

import ch.ethz.ssh2.crypto.digest.HashForSSH2Types;
import ch.ethz.ssh2.log.Logger;
import ch.ethz.ssh2.signature.ECDSAVerify;
import ch.ethz.ssh2.util.StringEncoder;

/**
 * Implements ECDH key exchange for SSH as defined in RFC 5656 Section 4.
 * Supports ecdh-sha2-nistp256, ecdh-sha2-nistp384, and ecdh-sha2-nistp521.
 *
 * @author ganymed-ssh2
 */
public class EcdhExchange
{
	private static final Logger log = Logger.getLogger(EcdhExchange.class);

	/** SSH kex algorithm name for nistp256 */
	public static final String KEX_ECDH_SHA2_NISTP256 = "ecdh-sha2-nistp256";
	/** SSH kex algorithm name for nistp384 */
	public static final String KEX_ECDH_SHA2_NISTP384 = "ecdh-sha2-nistp384";
	/** SSH kex algorithm name for nistp521 */
	public static final String KEX_ECDH_SHA2_NISTP521 = "ecdh-sha2-nistp521";

	private final String kexAlgorithm;
	private final String curveName;
	private final String hashAlgorithm;

	private ECPublicKey clientEphemeralPublicKey;
	private ECPrivateKey clientEphemeralPrivateKey;

	/** Client's ephemeral public key encoded as uncompressed point (Q_C) */
	private byte[] clientEphemeralPublicKeyEncoded;

	/** Server's ephemeral public key encoded as uncompressed point (Q_S) */
	private byte[] serverEphemeralPublicKeyEncoded;

	/** The shared secret K */
	private BigInteger k;

	public EcdhExchange(String kexAlgorithm) throws IOException
	{
		this.kexAlgorithm = kexAlgorithm;
		if (KEX_ECDH_SHA2_NISTP256.equals(kexAlgorithm))
		{
			curveName = "nistp256";
			hashAlgorithm = "SHA2-256";
		}
		else if (KEX_ECDH_SHA2_NISTP384.equals(kexAlgorithm))
		{
			curveName = "nistp384";
			hashAlgorithm = "SHA2-256"; /* RFC 5656 uses SHA-256 for p384 too? Actually no. */
		}
		else if (KEX_ECDH_SHA2_NISTP521.equals(kexAlgorithm))
		{
			curveName = "nistp521";
			hashAlgorithm = "SHA2-512";
		}
		else
		{
			throw new IOException("Unknown ECDH kex algorithm: " + kexAlgorithm);
		}
	}

	/**
	 * Returns the hash function name used for key derivation with this kex algorithm.
	 */
	public String getHashAlgorithm()
	{
		/*
		 * Per RFC 5656 Section 6.2.1:
		 *   ecdh-sha2-nistp256   => SHA-256
		 *   ecdh-sha2-nistp384   => SHA-384
		 *   ecdh-sha2-nistp521   => SHA-512
		 */
		if (KEX_ECDH_SHA2_NISTP256.equals(kexAlgorithm))
			return "SHA2-256";
		if (KEX_ECDH_SHA2_NISTP384.equals(kexAlgorithm))
			return "SHA2-384";
		return "SHA2-512";
	}

	/**
	 * Initializes the client side: generates an ephemeral EC key pair and
	 * returns the client's public key Q_C (uncompressed point encoding).
	 */
	public byte[] clientInit(SecureRandom rnd) throws IOException
	{
		try
		{
			String jceCurve = ECDSAVerify.getJceCurveName(curveName);
			KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
			kpg.initialize(new ECGenParameterSpec(jceCurve), rnd);
			KeyPair kp = kpg.generateKeyPair();

			clientEphemeralPublicKey = (ECPublicKey) kp.getPublic();
			clientEphemeralPrivateKey = (ECPrivateKey) kp.getPrivate();

			clientEphemeralPublicKeyEncoded = encodePublicKey(clientEphemeralPublicKey);
			return clientEphemeralPublicKeyEncoded;
		}
		catch (NoSuchAlgorithmException e)
		{
			throw new IOException("EC algorithm not available: " + e.getMessage(), e);
		}
		catch (InvalidAlgorithmParameterException e)
		{
			throw new IOException("Invalid EC parameter: " + e.getMessage(), e);
		}
	}

	/**
	 * Sets the server's ephemeral public key Q_S (uncompressed point encoding)
	 * and computes the shared secret K.
	 */
	public void setServerPublicKey(byte[] qS) throws IOException
	{
		this.serverEphemeralPublicKeyEncoded = qS;
		try
		{
			ECParameterSpec params = ECDSAVerify.getParameterSpec(curveName);
			ECPublicKey serverKey = decodePublicKey(qS, params);
			this.k = computeSharedSecret(serverKey);
		}
		catch (Exception e)
		{
			throw new IOException("Failed to compute ECDH shared secret: " + e.getMessage(), e);
		}
	}

	/**
	 * Returns the client's ephemeral public key Q_C encoded as uncompressed point.
	 */
	public byte[] getClientPublicKey()
	{
		if (clientEphemeralPublicKeyEncoded == null)
			throw new IllegalStateException("EcdhExchange not initialized!");
		return clientEphemeralPublicKeyEncoded;
	}

	/**
	 * Returns the shared secret K as a BigInteger.
	 */
	public BigInteger getK()
	{
		if (k == null)
			throw new IllegalStateException("Shared secret not yet computed!");
		return k;
	}

	/**
	 * Computes the exchange hash H per RFC 5656 Section 4.
	 *
	 * H = hash(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K)
	 *
	 * where all strings are SSH-encoded (length-prefixed).
	 */
	public byte[] calculateH(byte[] clientVersion, byte[] serverVersion,
			byte[] clientKexPayload, byte[] serverKexPayload,
			byte[] hostKey)
	{
		HashForSSH2Types hash = new HashForSSH2Types(getHashAlgorithm());

		if (log.isInfoEnabled())
		{
			log.info("ECDH Client version: '" + StringEncoder.GetString(clientVersion) + "'");
			log.info("ECDH Server version: '" + StringEncoder.GetString(serverVersion) + "'");
		}

		hash.updateByteString(clientVersion);
		hash.updateByteString(serverVersion);
		hash.updateByteString(clientKexPayload);
		hash.updateByteString(serverKexPayload);
		hash.updateByteString(hostKey);

		/* Q_C and Q_S are SSH strings (length-prefixed byte arrays) */
		hash.updateByteString(clientEphemeralPublicKeyEncoded);
		hash.updateByteString(serverEphemeralPublicKeyEncoded);

		/* K is encoded as an MPINT */
		hash.updateBigInt(k);

		return hash.getDigest();
	}

	/**
	 * Computes the ECDH shared secret from the peer's public key.
	 */
	private BigInteger computeSharedSecret(ECPublicKey peerPublicKey) throws IOException
	{
		try
		{
			KeyAgreement ka = KeyAgreement.getInstance("ECDH");
			ka.init(clientEphemeralPrivateKey);
			ka.doPhase(peerPublicKey, true);
			byte[] sharedSecretBytes = ka.generateSecret();
			/* Interpret as positive big-endian integer */
			return new BigInteger(1, sharedSecretBytes);
		}
		catch (NoSuchAlgorithmException e)
		{
			throw new IOException("ECDH algorithm not available: " + e.getMessage(), e);
		}
		catch (InvalidKeyException e)
		{
			throw new IOException("Invalid key for ECDH: " + e.getMessage(), e);
		}
	}

	/**
	 * Encodes an EC public key as an uncompressed point: 0x04 || X || Y.
	 */
	private byte[] encodePublicKey(ECPublicKey key) throws IOException
	{
		ECParameterSpec params = key.getParams();
		int fieldSize = (params.getCurve().getField().getFieldSize() + 7) / 8;
		ECPoint w = key.getW();

		byte[] xBytes = toFixedLength(w.getAffineX(), fieldSize);
		byte[] yBytes = toFixedLength(w.getAffineY(), fieldSize);

		byte[] encoded = new byte[1 + 2 * fieldSize];
		encoded[0] = 0x04;
		System.arraycopy(xBytes, 0, encoded, 1, fieldSize);
		System.arraycopy(yBytes, 0, encoded, 1 + fieldSize, fieldSize);
		return encoded;
	}

	/**
	 * Decodes an uncompressed EC point byte string to an ECPublicKey.
	 */
	private ECPublicKey decodePublicKey(byte[] encoded, ECParameterSpec params) throws Exception
	{
		if (encoded.length == 0 || encoded[0] != 0x04)
			throw new IOException("EC point not in uncompressed form");

		int coordLen = (encoded.length - 1) / 2;
		byte[] xBytes = new byte[coordLen];
		byte[] yBytes = new byte[coordLen];
		System.arraycopy(encoded, 1, xBytes, 0, coordLen);
		System.arraycopy(encoded, 1 + coordLen, yBytes, 0, coordLen);

		ECPoint w = new ECPoint(new BigInteger(1, xBytes), new BigInteger(1, yBytes));

		java.security.KeyFactory kf = java.security.KeyFactory.getInstance("EC");
		java.security.spec.ECPublicKeySpec spec = new java.security.spec.ECPublicKeySpec(w, params);
		return (ECPublicKey) kf.generatePublic(spec);
	}

	/**
	 * Converts a BigInteger to a fixed-length byte array (big-endian, unsigned).
	 */
	private byte[] toFixedLength(BigInteger value, int length) throws IOException
	{
		byte[] raw = value.toByteArray();
		if (raw.length == length)
			return raw;
		if (raw.length > length && raw[0] == 0 && raw.length == length + 1)
		{
			byte[] trimmed = new byte[length];
			System.arraycopy(raw, 1, trimmed, 0, length);
			return trimmed;
		}
		if (raw.length < length)
		{
			byte[] padded = new byte[length];
			System.arraycopy(raw, 0, padded, length - raw.length, raw.length);
			return padded;
		}
		throw new IOException("Value too large for field size " + length);
	}

	/**
	 * Returns true if the given kex algorithm is an ECDH algorithm.
	 */
	public static boolean isEcdhKexAlgorithm(String kexAlgo)
	{
		return KEX_ECDH_SHA2_NISTP256.equals(kexAlgo)
				|| KEX_ECDH_SHA2_NISTP384.equals(kexAlgo)
				|| KEX_ECDH_SHA2_NISTP521.equals(kexAlgo);
	}
}
