/*
 * Copyright (c) 2006-2013 Christian Plattner. All rights reserved.
 * Please refer to the LICENSE.txt for licensing details.
 */
package ch.ethz.ssh2.signature;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.InvalidKeySpecException;

/**
 * Represents an EC private key for use with ECDSA in SSH.
 *
 * @author ganymed-ssh2
 */
public class ECPrivateKey
{
	private final String curveName;
	private final BigInteger s;
	private final ECParameterSpec params;

	public ECPrivateKey(String curveName, BigInteger s, ECParameterSpec params)
	{
		this.curveName = curveName;
		this.s = s;
		this.params = params;
	}

	public String getCurveName()
	{
		return curveName;
	}

	public BigInteger getS()
	{
		return s;
	}

	public ECParameterSpec getParams()
	{
		return params;
	}

	public java.security.interfaces.ECPrivateKey toJavaKey() throws NoSuchAlgorithmException, InvalidKeySpecException
	{
		KeyFactory kf = KeyFactory.getInstance("EC");
		ECPrivateKeySpec spec = new ECPrivateKeySpec(s, params);
		return (java.security.interfaces.ECPrivateKey) kf.generatePrivate(spec);
	}
}
