# Architecture

The home network is a mobile virtual network operator. A handset attaches through a tower operator. That visited network authenticates the subscriber with the home network over Diameter and opens packet tunnels with GTP. The home packet gateway assigns the handset an address and forwards its traffic. Voice and text are applications on a tunnel into the home multimedia subsystem. A roaming partner is another visited network on the same interconnect.

## Parties

The handset is the subscriber's phone. Its eUICC holds operator profiles and the authentication key. The carrier bundle holds the settings for one operator. The handset speaks the radio and the NAS session to the visited network. It does not speak Diameter or GTP.

The visited network is a tower operator. It has three functions:

- The eNodeB is the cell the handset camps on.
- The MME terminates the handset's NAS session. It is the Diameter client toward the home network and the GTP control client toward the serving gateway.
- The serving gateway (SGW) forwards the handset's packets between the eNodeB and the home packet gateway.

A roaming partner has the same three functions, in its own network, with its own host identity, realm, and visited PLMN.

The interconnect carries traffic between a visited network and the home network. It forwards Diameter associations and GTP packets. It does not interpret a subscriber.

The home network has these functions:

- The Diameter edge admits a visited peer and routes S6a requests to the home subscriber service.
- The home subscriber service (HSS) keeps the subscriber record, derives authentication vectors, and stores which MME is serving the handset.
- The packet gateway (PGW) terminates GTP, assigns the handset its IPv4 address, and forwards the inner packets.
- The IMS handles registration, calls, and SMS for the `ims` access point.
- The message center stores MMS. The entitlement server gives the handset its carrier configuration. The SM-DP+ delivers a profile into an eUICC.

## Interfaces

Diameter runs over SCTP on port 3868. GTPv2-C runs over UDP on port 2123. GTP-U runs over UDP on port 2152. S6a is the Diameter application between an MME and the home subscriber service. Its application id is 16777251.

| Path | Interface | Protocol | Purpose |
| --- | --- | --- | --- |
| Handset and eNodeB | LTE-Uu | Radio | The handset's connection to a cell |
| eNodeB and MME | S1-MME | S1AP over SCTP | Attach and bearer signaling for the handset |
| eNodeB and SGW | S1-U | GTP-U over UDP | Subscriber packets on each bearer |
| MME and Diameter edge | S6a, across the interconnect | Diameter over SCTP | Authentication and location |
| Diameter edge and home subscriber service | S6a | Diameter over SCTP | Those requests, from an admitted peer |
| MME and SGW | S11 | GTPv2-C over UDP | Creating a session and adding a bearer |
| SGW and packet gateway | S5, or S8 for a roaming partner | GTPv2-C and GTP-U over UDP | Session setup and subscriber packets |
| Packet gateway and the internet | SGi | IP | Traffic for the internet access point |
| Packet gateway and IMS | SGi | IP | Traffic for the `ims` access point |
| Handset and entitlement server | | HTTPS | Carrier configuration |
| Handset and SM-DP+ | | HTTPS | Profile delivery to the eUICC |
| Handset and message center, through the internet bearer | | HTTP | MMS retrieval |

SIP between the handset and the IMS travels inside the `ims` bearer. The packet gateway routes that bearer into the IMS.

## Handset configuration

The eUICC has a 32-digit EID. It stores profiles and enables at most one. A profile carries an ICCID, an IMSI, and the operator identity: MCC and MNC, and optionally GID1, GID2, and the service provider name. The profile is installed only when it was bound to this card's EID. The authentication key and the sequence number stay inside the eUICC. The carrier bundle cannot read them.

The carrier bundle applies to the enabled profile when the MCC and MNC match and each GID or service provider name that the bundle specifies also matches. From the profile it takes the IMSI and the ICCID. From itself it supplies the access points, the IMS setting, the message-center URL, and the entitlement server. It may also name an SM-DP+ and a matching ID.

When a profile is not yet on the card, the handset asks that SM-DP+ for a download, naming the EID and the matching ID. The profile contents are delivered to the eUICC. The bundle does not receive them.

The handset fetches its carrier configuration from the entitlement server over HTTPS.

## Attach

An association between an MME and the Diameter edge begins with Capabilities-Exchange. Each side states its Origin-Host, Origin-Realm, and the applications it supports. S6a is one of them. After the exchange, the edge treats that Origin-Host as the peer on the association.

The handset camps on a cell and sends an attach to the MME. The MME then does the following.

1. It sends Authentication-Information to the home realm. The request names the IMSI, the visited PLMN, and a request for one E-UTRAN vector. The Diameter edge delivers it to the home subscriber service when the request's Origin-Host is the peer from the handshake and the destination realm is the home realm.
2. The home subscriber service loads the subscriber key and sequence number and derives an authentication vector: RAND, AUTN, XRES, and KASME. The key is not part of the answer. The service refuses an IMSI it does not have, and it refuses a visited PLMN the subscriber is not allowed to use.
3. The MME sends RAND and AUTN to the handset and keeps XRES and KASME. The eUICC checks AUTN, including that the sequence number is fresh, and returns RES. The MME continues only when RES equals XRES. Both sides then hold the same KASME, and the NAS session is protected with keys derived from it.
4. The MME sends Update-Location for the same IMSI, visited PLMN, and E-UTRAN access. The home subscriber service records the request's Origin-Host as the MME serving that IMSI and answers with the subscription.
5. The subscription carries the MSISDN, the subscriber status, and an access-point profile. The profile lists two access points. The internet access point is the default, for general traffic, on a non-guaranteed bearer. The `ims` access point is for the multimedia subsystem, on a signaling bearer that stays up. Each entry has PDN type IPv4, a QCI, and an aggregate bitrate.

The attach itself asks for the default access point from the carrier bundle. The handset then asks for a second PDN connection to `ims`. Each request is a separate session.

## Sessions and the user plane

For each access point the MME sends a Create Session Request to the SGW, and the SGW sends a Create Session Request to the home packet gateway. The request carries the IMSI, the access point, the bearer QCI, and the sender's user-plane tunnel endpoint. The packet gateway allocates an IPv4 address for the handset, chooses the network behind that access point, and answers with its own tunnel endpoint. The endpoint identifiers then label the uplink and downlink GTP-U tunnels.

Subscriber packets are IP datagrams inside GTP-U. The eNodeB sends them to the SGW, and the SGW sends them to the packet gateway. The gateway removes GTP and forwards the inner datagram. Downlink uses the tunnel endpoint that belongs to the previous hop. Packets on the internet access point leave toward the public internet. Packets on the `ims` access point stay inside the home multimedia network.

The gateway terminates a session that was opened by a roaming partner the same way. The partner's SGW reaches it over S8, and the handset's address is still one the home gateway assigned.

## Voice and messages

The handset registers with the IMS over SIP on the `ims` bearer. That bearer stays established so the handset can receive a call or a message.

A call is a SIP `INVITE`. The IMS returns `180` while the destination is ringing and `200` when it is answered. The IMS then has the packet gateway add a dedicated bearer on the existing `ims` session, with the conversational-voice QCI. The gateway sends a Create Bearer Request toward the SGW and the MME. Voice media is RTP on that bearer. The SIP signaling stays on the default `ims` bearer. A `BYE` ends the call and the dedicated bearer.

An SMS is a SIP `MESSAGE` on the `ims` bearer. The body is a 3GPP SMS, with the text in GSM 7-bit encoding.

An MMS is fetched over HTTP from the message center named in the carrier bundle, using the internet bearer. The handset learns that a message is waiting from an SMS. The message body describes the layout of the parts.

## Roaming

A roaming partner is a visited network with its own MME, SGW, eNodeB, Origin-Host, realm, and visited PLMN. Its MME opens its own Diameter association to the home edge and runs the same Authentication-Information and Update-Location exchange. The home subscriber service replaces the recorded serving MME with the partner's Origin-Host. The partner's SGW opens the internet session and the `ims` session on the home packet gateway over S8. The authentication key remains in the home subscriber service and in the eUICC.
