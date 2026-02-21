/*
 * Copyright (c) 2006-2013 Christian Plattner. All rights reserved.
 * Please refer to the LICENSE.txt for licensing details.
 */
package ch.ethz.ssh2.packets;

import java.io.IOException;

/**
 * SSH_MSG_KEX_ECDH_REPLY (type 31) per RFC 5656 Section 4.
 * Contains the server's host key K_S, ephemeral public key Q_S, and exchange hash signature.
 *
 * @author ganymed-ssh2
 */
public class PacketKexEcdhReply
{
	byte[] payload;

	/** Server's host public key K_S */
	byte[] hostKey;

	/** Server's ephemeral public key Q_S (uncompressed EC point) */
	byte[] qS;

	/** Signature of the exchange hash H */
	byte[] signature;

	public PacketKexEcdhReply(byte[] hostKey, byte[] qS, byte[] signature)
	{
		this.hostKey = hostKey;
		this.qS = qS;
		this.signature = signature;
	}

	public PacketKexEcdhReply(byte[] payload, int off, int len) throws IOException
	{
		this.payload = new byte[len];
		System.arraycopy(payload, off, this.payload, 0, len);

		TypesReader tr = new TypesReader(payload, off, len);

		int packetType = tr.readByte();

		if (packetType != Packets.SSH_MSG_KEXDH_REPLY)
			throw new IOException("This is not a SSH_MSG_KEX_ECDH_REPLY! (" + packetType + ")");

		hostKey = tr.readByteString();
		qS = tr.readByteString();
		signature = tr.readByteString();

		if (tr.remain() != 0)
			throw new IOException("Padding in SSH_MSG_KEX_ECDH_REPLY!");
	}

	public byte[] getHostKey()
	{
		return hostKey;
	}

	public byte[] getQS()
	{
		return qS;
	}

	public byte[] getSignature()
	{
		return signature;
	}

	public byte[] getPayload()
	{
		if (payload == null)
		{
			TypesWriter tw = new TypesWriter();
			tw.writeByte(Packets.SSH_MSG_KEXDH_REPLY);
			tw.writeString(hostKey, 0, hostKey.length);
			tw.writeString(qS, 0, qS.length);
			tw.writeString(signature, 0, signature.length);
			payload = tw.getBytes();
		}
		return payload;
	}
}
