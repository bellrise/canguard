CANguard protocol
=================

This protocol  allows  for  confidential  and  authenticated  communication
between two nodes on a CAN-FD bus. It is designed to be easily  implemented
within existing systems and to not disturb  regular  traffic.  Within  this
document,  the  initiating  side  (which  is  the  node  which  starts  the
conversation) will be named A, and the peer  for  this  handshake  will  be
named B. A limitation of CAN-FD are 64-byte frames, meaning  the  handshake
may take multiple frames to finish.

If the reader assumes some information might be missing or  is  incomplete,
see the original implementation in https://github.com/bellrise/canguard.


1. Definitions
--------------

- **Node**: usually a seperate device, this always  means  a  seperate  CAN
  transceiver on the same bus. Sometimes called side or peer.
- **Handshake**:  initial  communication  between  two  nodes,   used   for
  establishing cryptographic information used for encrypted communication.
- **Address block**: block of CAN IDs assigned to the node,  each  seperate
  CAN ID represents a different port. Each node gets an address block of 16
  values, which means that each  node  can  have  15  established  CANguard
  connections at once.
- **Port**: communication endpoint for a established pair, similar  to  TCP
  or UDP the conversation pair is defined by their addresses and ports in a
  4-value tuple. Each node is responsible for its 16 unique ports.
- **Control port**: port 0 of the address block, used  for  establishing  a
  conversation.
- **Data port**: port 1 to 15, used for transfering CANguard frames between
  two nodes. Each data port is allocated for a seperate conversation.


2. Framing
----------

Only KEYSHARE frames have a proper structure, the  other  forms  of  frames
either have no metadata or are  dynamically  selected  based  on  the  data
length.


[a] KEYSHARE frames shall contain the following::

     0      7 8     15 16    23 24    31 b
    +--------+--------+--------+--------+ 0 B
    |Ver|Port| Flags  | User F.| F. Type|
    +--------+--------+--------+--------+ 4 B
    | Calling Address                   |
    +--------+--------+--------+--------+ 8 B
    | Nonce                             |
    |                                   |
    +--------+--------+--------+--------+ 16 B
    |                                   |
    | Node Name                         |
    |                                   |
    |                                   |
    +--------+--------+--------+--------+ 32 B
    |                                   |
    |                                   |
    |                                   |
    | ECC Public Key                    |
    |                                   |
    |                                   |
    |                                   |
    |                                   |
    +--------+--------+--------+--------+ 64 B

[b] 'Ver' are the 4 bits of the protocol  version,  this  document  defines
version 0.

[c] 'Port' is a 4 bit value with the destination  port  of  the  node.  See
definitions of port, control port and data port.

[d] 'Flags' is a 4-bit field defining the following flags:
    - `FWANTSIGN` (01h) requests a key signature from the peer.
    - `FWITHSIGN` (10h) notifies the receiver  that  the  next  frame  will
      contain the full signature of 64 bytes.

[e] 'User  Flags'  are  4  bits  available  for  the  user  to  modify  the
functionality  of  this  protocol,  possibly  adding  more  frames  to  the
conversation. Note that to conform to this  document  the  KEYSHARE  frames
payload may not be interpreted differently.

[f] 'Frame Type' is a 8 bit value containing the type of the frame:
    - `KEYSHARE` (00h)

[g] 'Calling Address' contains the base address of  the  node  sending  the
frame. It is known that only  25  bits  are  required,  but  4  bytes  were
selected for ease of use; to reduce the amount of bit manipulation.

[h] 'Nonce' contains a random 8 byte value used for session key derivation.
Each side generates their own random nonce using a CRNG.

[i] 'Node Name' is a 16 byte area for  the  sending  node  to  place  their
device name or preferably the serial number. This is an ASCII string up  to
16 characters, it can be shortened to any length using  a  null  terminator
after the last character. This means that a "ABC\0" will be interpreted  as
a 3-character name. If the node  selects  a  16  character  name,  no  null
terminator must be used. This is  used  for  the  cryptographic  signature,
meaning it may not be modified once defined.

[j] 'ECC Public Key' is the public key component of the  unique  Curve25519
key pair generated for each node, used for X25519.


3. Establishing a session
-------------------------

[a] Creating a new session between two nodes means the exchanging  of  keys
and cryptographic nonces. The node address is defined as  the  base  ID  of
that node and the respective port. The handshake is as follows::

    +--------+                  +--------+
    | NODE A |                  | NODE B |
    +--------+                  +--------+
         |                          |
         | ------- KEYSHARE ------> |   Initiator sends a KEYSHARE frame to
         | id=BASE_B+0 port=X       |   B's control port, with the allocated
         | addr=BASE_A f=FWANTSIGN  |   local port number. If no previous
         |                          |   connections were present this is
         |                          |   usually port 1 (selected from 1-15).
         |                          |   Initiator requests a signature with
         |                          |   flags set to FWANTSIGN.
         |                          |
         | <------ KEYSHARE ------- |   B replies to A with its own allocated
         | id=BASE_A+X port=Y       |   port Y to the base address of A plus
         | f=FWITHSIGN              |   port number X. The keyshare contains
         |                          |   another random nonce.
         |                          |
         | <------- KEYSIGN ------- |   B immediately sends a KEYSIGN frame
         | id=BASE_A+X              |   with the 64-byte key signature in
         |                          |   reply to FWANTSIGN (previous frame has
         |                          |   FWITHSIGN flag set).
         |                          |
         | ------- KEYACCEPT -----> |   When A verifies the signature and
         |                          |   accepts the connection, it sends out
         |                          |   a keyaccept which is a regular data
         |                          |   packet with random payload, confirmimg
         |                          |   the connection.
         .                          .
         .                          .
         All further frames are encrypted
         using the session keys.

[b] If all frames get exchanged correctly, all traffic between BASE_A+X and
BASE_B+Y are now data packets encrypted with the  session  keys.  The  data
packets are framed as such::

    +------------------------...   ...--+------------------------------+
    | Payload (1-60 bytes)              | Authentication tag (4 bytes) |
    +------------------------...   ...--+------------------------------+

This frame is then encrypted with the AES-CTR-based stream cipher generated
based on the session keys.


4. Deriving session keys
------------------------

[a] Session keys are derived from the shared secret  value  from  the  ECDH
X25519 key exchange, and the public nonce values in such a  way  that  four
symetrical encryption keys are the result. Each pair is used for a seperate
direction: from A to B and B to A.

[b] Used names:

- **dA**: private key component of A
- **dB**: private key component of B
- **QA**: public key component of A
- **QB**: public key component of B
- **K**: is the shared secret from X25519 exchange
- **send_dkey**: data key used for encrypting outgoing messages
- **send_mkey**: MAC key used for authenticating outgoing messages
- **recv_dkey**: data key used for decrypting incoming messages
- **recv_mkey**: MAC key used for decrypting incoming messages

[c] On the initiator side::

    nonce       = A_nonce || B_nonce
    K           = X25519(dA, QB)
    send_dkey   = HKDF-HMAC-Blake2s(K, nonce, "v=0; d=B; p=data")
    recv_dkey   = HKDF-HMAC-Blake2s(K, nonce, "v=0; d=A; p=data")
    send_mkey   = HKDF-HMAC-Blake2s(K, nonce, "v=0; d=B; p=sign")
    recv_mkey   = HKDF-HMAC-Blake2s(K, nonce, "v=0; d=A; p=sign")

[d] On the client side::

    nonce       = A_nonce || B_nonce
    K           = X25519(dB, QA)
    send_dkey   = HKDF-HMAC-Blake2s(K, nonce, "v=0; d=A; p=data")
    recv_dkey   = HKDF-HMAC-Blake2s(K, nonce, "v=0; d=B; p=data")
    send_mkey   = HKDF-HMAC-Blake2s(K, nonce, "v=0; d=A; p=sign")
    recv_mkey   = HKDF-HMAC-Blake2s(K, nonce, "v=0; d=B; p=sign")

[e] Where X25519(a, b) returns a shared secret based on both key pairs,  as
defined in RFC 7748.

[f] Where HKDF-HMAC-Blake2s(key, salt, info) returns  a  256-bit  key.  The
HKDF function used is defined in RFC 5869, with Blake2s as  the  underlying
HMAC function defined in RFC 7693. Note that the basic,  non-keyed  version
of Blake2s is used and the HMAC functionality is provided by  HMAC  defined
in RFC 2104.


4. Closing a session
--------------------

[a] When a side wants to close a connection, it may send a LINKSTOP message
to the control port of the other side. The contents are the following::

     0      7 8     15 16    23 24    31 b
    +--------+--------+--------+--------+ 0 B
    |Ver|Port| Flags  | User F.| F. Type|
    +--------+--------+--------+--------+ 4 B
    | Calling Address                   |
    +--------+--------+--------+--------+ 8 B
    | Reason | (resv, must be 0)        |
    +--------+                          +
    |                                   |
    +--------+--------+--------+--------+ 16 B
    |                                   |
    | Node Name                         |
    |                                   |
    |                                   |
    +--------+--------+--------+--------+ 32 B
    |                                   |
    |                                   |
    |                                   |
    | ECC Public Key                    |
    |                                   |
    |                                   |
    |                                   |
    |                                   |
    +--------+--------+--------+--------+ 64 B

[b] 'Frame type' is set to `LINKSTOP` (01h).

[c] All previously named flags adhere to the  same  rules.  The  new  field
compared to the KEYSHARE frame is 'Reason'. This will tell the  other  side
why the node wants to close a connection. The supported values are:
    - `END` (00h) regular end connection, no errors,
    - `BADDECRYPT` (01h) node failed to decrypt frame within N counters.

