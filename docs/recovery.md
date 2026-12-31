# Recovery and rollback

Where each recovery step is written down, and a checklist for going back to an earlier version. The commands live on the pages linked here, which own them; this page does not repeat them. It says plainly what is not yet written up. Nothing here has been run as a single drill with DNS stopped.

## Keep a second resolver
Give your clients a second DNS server in your router's DHCP settings, so a stopped node does not stop name lookups on the network. Make it a second TelltaleDNS node ([a cluster](running/cluster.md)). Any other server there, such as a public resolver or the router, gets some lookups even while the first node is running, and those skip your blocking ([Leak tests and a second DNS server](running/install-and-operate.md#leak-tests-and-a-second-dns-server)). With only one node, leaving the second field empty keeps every lookup filtered; lookups then stop while the node is down.

## Before an upgrade
1. Note the version (`telltale --version`) and make a backup: `telltale backup create -o before-upgrade.ttbk` ([Backups and moving to a new machine](running/install-and-operate.md#backups-and-moving-to-a-new-machine)).
2. Read the release notes' "Upgrading from" section for the version you are going to, and the "Going back" note of each feature you turn on afterwards ([Stability and compatibility](stability.md) says what has stayed compatible).

## Going back to an earlier version
1. **Take out what the earlier version does not know.** It refuses a configuration key it has not heard of. Remove those keys from your config files, from Helm values, and from settings made in the web UI, using the release notes and the "Going back" notes in the [running guide](running.md). In a cluster, let the change replicate before a node is rolled back (the "Going back" notes say so).
2. **Native install:** `sudo telltale self-update --to <version> --restart` installs that version from its own release page, an older one included, and keeps the binary it replaces as `telltale.old` ([Raspberry Pi and Linux](running/install-and-operate.md#raspberry-pi-and-linux)).
3. **Docker Compose:** `TELLTALE_TAG=<version> docker compose up -d` pins a release ([the Compose bundle](../deploy/compose/README.md)).
4. **Check it:** `dig @<address> example.com` from another machine, then the Cluster page in the web UI.

Not yet written up, because it has not been tried: the order in which to roll back the nodes of a cluster, and going back with Helm. Until then, take a backup first and go back one node at a time, checking each node before the next.

## When something is wrong
- **Port 53 is in use** at start: "Port 53 already in use" in [Raspberry Pi and Linux](running/install-and-operate.md#raspberry-pi-and-linux).
- **A node stops answering:** [the watchdog](running/install-and-operate.md#when-a-node-stops-answering-the-watchdog) restarts a node that hangs and writes a dump.
- **A node is down for planned work:** [Taking a node down for maintenance](running/safe-changes.md#taking-a-node-down-for-maintenance).
- **The admin password is lost:** "Lost the admin password" in [Users, roles and sign-in](running/users-and-sign-in.md).
- **The first admin was never created:** the first-admin step is at the top of [Users, roles and sign-in](running/users-and-sign-in.md).
- **A node refuses its configuration at start:** `telltale config check <file>` checks a file without starting anything.
- **You want the machine to resolve names without TelltaleDNS:** uninstalling asks to give back the system resolver's stub listener if the install turned it off ([Raspberry Pi and Linux](running/install-and-operate.md#raspberry-pi-and-linux)).
- **A new machine:** [restore from a backup](running/install-and-operate.md#backups-and-moving-to-a-new-machine).
- **You need help:** [the support package](running/install-and-operate.md#support-package) holds what a maintainer needs; use **Preview what it holds** to see every file before you share it.
