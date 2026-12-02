# pseudo-mvno

A simulation of a mobile virtual network operator and the peers it talks to: handsets, tower operators, and roaming partners.

The testbed program runs the parties in one process. The home service and the tower can also run as their own programs. The links between parties are simulated, so a test can add latency, loss, and reordering. Signaling between a tower operator and the home network uses Diameter. Once a session exists, subscriber traffic uses GTP.

The testbed is also where worked examples of signaling failures live. The first of those is a peer whose handshake identity and whose later Origin-Host are not the same name, and a home network that trusts the name inside the message.
