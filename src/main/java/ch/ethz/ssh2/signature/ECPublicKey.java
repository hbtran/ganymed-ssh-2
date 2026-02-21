/*
 * Copyright (c) 2006-2013 Christian Plattner. All rights reserved.
 * Please refer to the LICENSE.txt for licensing details.
 */
package ch.ethz.ssh2.signature;

import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.InvalidKeySpecException;

/**
 * Represents an EC public key for use with ECDSA in SSH.
 * Wraps Java's ECPublicKey with SSH-specific curve identification.
 *
 * @author ganymed-ssh2
 */
public class ECPublicKey
{
	private final String curveName;
	private final ECPoint w;
	private final ECParameterSpec params;

	public ECPublicKey(String curveName, ECPoint w, ECParameterSpec params)
	{
		this.curveName = curveName;
		this.w = w;
		this.params = params;
	}

	public String getCurveName()
	{
		return curveName;
	}

	public ECPoint getW()
	{
		return w;
	}

	public ECParameterSpec getParams()
	{
		return params;
	}

	public java.security.interfaces.ECPublicKey toJavaKey() throws NoSuchAlgorithmException, InvalidKeySpecException
	{
		KeyFactory kf = KeyFactory.getInstance("EC");
		ECPublicKeySpec spec = new ECPublicKeySpec(w, params);
		return (java.security.interfaces.ECPublicKey) kf.generatePublic(spec);
	}
}
