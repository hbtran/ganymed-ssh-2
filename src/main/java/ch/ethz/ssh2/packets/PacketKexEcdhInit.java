/*
 * Copyright (c) 2006-2013 Christian Plattner. All rights reserved.
 * Please refer to the LICENSE.txt for licensing details.
 */
package ch.ethz.ssh2.packets;

import java.io.IOException;

/**
 * SSH_MSG_KEX_ECDH_INIT (type 30) per RFC 5656 Section 4.
 * Contains the client's ephemeral public key Q_C encoded as an uncompressed point.
 *
 * @author ganymed-ssh2
 */
public class PacketKexEcdhInit
{
	byte[] payload;

	/** Client's ephemeral public key Q_C (uncompressed EC point) */
	byte[] qC;

	public PacketKexEcdhInit(byte[] qC)
	{
		this.qC = qC;
	}

	public PacketKexEcdhInit(byte[] payload, int off, int len) throws IOException
	{
		this.payload = new byte[len];
		System.arraycopy(payload, off, this.payload, 0, len);

		TypesReader tr = new TypesReader(payload, off, len);

		int packetType = tr.readByte();

		if (packetType != Packets.SSH_MSG_KEXDH_INIT)
			throw new IOException("This is not a SSH_MSG_KEX_ECDH_INIT! (" + packetType + ")");

		qC = tr.readByteString();

		if (tr.remain() != 0)
			throw new IOException("Padding in SSH_MSG_KEX_ECDH_INIT!");
	}

	public byte[] getQC()
	{
		return qC;
	}

	public byte[] getPayload()
	{
		if (payload == null)
		{
			TypesWriter tw = new TypesWriter();
			tw.writeByte(Packets.SSH_MSG_KEXDH_INIT);
			tw.writeString(qC, 0, qC.length);
			payload = tw.getBytes();
		}
		return payload;
	}
}
