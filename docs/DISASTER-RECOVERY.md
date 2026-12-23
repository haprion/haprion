# Disaster recovery

> **This is a template, not a procedure that works as shipped.** Haprion can back up a
> node and restore it onto a machine you provide. Everything around that - where the machine
> comes from, how the management host itself survives, who fails over and when, what runs on a
> node after it is back - belongs to your environment, and only you can decide it. Work through
> this document, write down your answers, and rehearse them before you need them. Using the
> restore at all is optional; a site that rebuilds nodes another way loses nothing by ignoring it.

Names follow the rest of the documentation: the management host is `mgr`, the cluster is `alpha`,
its nodes are `node-a` and `node-b`, and addresses come from RFC 5737. Replace every `<...>` with
your own answer.

## What the product gives you

| Piece | What it does | Reference |
|---|---|---|
| State backup | Archives each node of a cluster, validated before it gets its permanent name, root-only. On a schedule per cluster or on demand, from the terminal or the *Node backups* page. | [Runtime policy](user-manual.md#runtime-policy) |
| Node restore | Puts an archive back as that node - onto an empty VM, or over the node itself - with a preview of every change before anything is written, and a test mode that never touches production addresses. | [Restoring a node](user-manual.md#restoring-a-node-onto-an-empty-vm) |
| Platform backup | A daily dump of the interface's database and a weekly proof that it restores. | [Backups](user-manual.md#backups-and-proving-they-restore) |

What a node archive holds: hostname and hosts, Netplan, keepalived and its address list,
`node.conf`, the node's SSH host keys and fetch keys, its accounts and password hashes, the service
accounts' `authorized_keys`, package and service state, which servers are drained or in
maintenance, and any path you list in `EXTRA_BACKUP_PATHS`. What it does not hold: the HAProxy
configuration, the certificates, the blocklists and the virtual patches - a restored node gets
them from the management host - and the node's own traffic log files. The requests in those are
in the interface's database, up to the last collection.

What the product does **not** do: create virtual machines, back up the management host, copy
archives off it, decide when to fail over, or configure what is yours on a node (configuration
management, monitoring agents, your own sudo rules).

## What keeps working without the management host

Nodes pull; nothing is pushed to them. A node serves its installed release on its own, and
keepalived moves the VIP between the pair without asking anyone. Losing the management host is not
a traffic outage. What stops:

| Stops | Consequence | How long you have |
|---|---|---|
| Deploys and publishing | no configuration change reaches a node | until a change is needed |
| Certificate renewal | certificates on the nodes and receivers keep working until they expire | the earliest expiry among them - check it, it is your deadline |
| State backups | the newest archive grows older | until a node needs restoring |
| The interface | no one can see or change anything through it | - |

A node that fails while the management host is down cannot be restored until the management host
is back: the restore runs from it. Restore the management host first.

## When the restore is the wrong tool

**A node you suspect is compromised.** The archive carries the node's SSH host keys and its fetch
keys, and a restore always puts them back - there is no option for fresh ones. A restore would hand
the attacker's knowledge of those keys to the new machine. Instead:

1. Remove the node's lines from the management host's pull accounts (one line per node, see
   [SSH identities](user-manual.md#ssh-identities)), so its keys fetch nothing.
2. Install the replacement as a new node ([Part 2](user-manual.md#part-2--the-nodes)): new keys,
   generated on it, and their public halves added on the management host.
3. Replace the certificates the node carried. It held their private keys.
4. Change the passwords of accounts that had one on the node; the archive and the node held their
   hashes.

**A management host you suspect is compromised.** Root there reaches every cluster and holds every
key it distributes ([PRIVILEGE.md](PRIVILEGE.md)). A restore alone does not end it. Take the host off
the network. Then use a new installation, or a manager from a backup taken **before** the break-in:
a later backup carries what the intruder left. A new installation makes the keys in 1-3 new itself.

**On a manager from a backup, first:**

1. **Its SSH host key.** `sudo rm /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub`, `sudo ssh-keygen -A`,
   then `sudo systemctl restart ssh.socket` (`ssh.service` when the socket is not active). A host
   certificate file is left alone.
2. **Its SSH identities.** Remove the keys, make them again, then the traffic collector's:

   ```bash
   sudo bash -c 'rm -f /root/.ssh/id_ed25519_{config_deploy,cert_deploy,server_state,node_status,node_probe,node_backup}{,.pub}'
   cd /usr/share/haprion-ui/install && sudo ./03-manager-keys [answers.env]
   sudo rm /etc/haprion/traffic-collector/id_ed25519 /etc/haprion/traffic-collector/id_ed25519.pub
   cd platform && sudo ./13-platform-traffic-collector [answers.env]
   ```

   Another name in your answers or runtime policy: use that one. A node takes the new public halves when its
   block is joined, as in the next part.
3. **Its two sealing key pairs.** Add a new one beside each, then enter the secrets again as the manual says,
   removing the old pair last: [the DNS profile pair](user-manual.md#the-dns-profile-key-pair) (*Replacing
   the key*) and [the sign-in pair](user-manual.md#signing-in-through-an-openid-connect-provider)
   (*Replacing the sign-in key*). Points 6, 7 and 10 below then enter the secrets again.

   ```bash
   cd /usr/share/haprion-ui/install/platform
   sudo env ROTATE=1 ./15-platform-dns-keys [answers.env] /usr/share/haprion-ui
   sudo env ROTATE=1 ./17-platform-oidc [answers.env] /usr/share/haprion-ui
   ```

**On a new installation, its clusters:** from a backup taken before the break-in, bring only what the table in
section 2 lists as existing only on the management host: the configuration repositories, the cluster file and the
certificate registry, and the database with `sudo haprion-backup restore <dump>`. Never bring back `/etc/ssh`,
`/root/.ssh`, `/etc/haprion/ui-secrets/` or `/etc/haprion/oidc/`.

**Then the nodes.** Whoever had root has every node's archive, with its SSH host key and fetch keys.
Update the node package first on each node (`sudo apt install haprion-node`); an older one does not know
`--new-keys`.

- A node that fetched a release after the break-in may have run what the intruder published, as root. Install
  it again as a new node, as under *A node you suspect is compromised*.
- Every other node (one that fetched nothing after the break-in), also one prepared by hand, one at a time:
  1. Make its SSH host key new: `sudo rm /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub`,
     `sudo ssh-keygen -A`, then `sudo systemctl restart ssh.socket` (`ssh.service` when the socket is not
     active).
  2. `sudo haprion-node-key --new-keys` makes new fetch keys and prints a block with the new host key. The
     node fetches nothing until a manager has joined that block.
  3. On the manager, add the block again ([Adding and removing a node](user-manual.md#adding-and-removing-a-node)).
     A node the manager has keeps its place and gets the new keys. A cluster the manager does not have is created
     with *Create cluster* and its first node's block, with the cluster ID and VIP it had; the others go in with
     *Add a node*.

  A node prepared by hand takes the same three steps: the `haprion-node` package has `haprion-node-key`. Do not run
  `04-node-prepare` again for new keys: it keeps the ones the node has, and its block (`haproxy-node-v1:`, with no
  one-time key) is refused by a manager that already has the node. The node is joined, like the others, from step 3.

**Then:**

4. **The node archives.** A restore puts the keys in an archive back. Take a new archive and keep only it, for
   each cluster: `sudo haprion-backup-schedule -c <cluster> --retention 1`, `sudo haprion-state-backup -c <cluster>`,
   then `--retention` back to the count you had. Delete the copies kept off the manager.
5. **Every certificate's key.** **Renew…** under *Certificates* issues a certbot certificate again with
   a new key (`sudo haprion-cert-renew --acme-now <id>`); an imported one needs a new certificate from its
   CA. Revoke the old ones where the CA allows it.
6. **The DNS provider credentials.** Make new tokens at each provider, replace them under
   *Certificates → DNS profiles*, and delete the old tokens at the provider.
7. **The sign-in provider's client secret.** Make a new one at the provider and enter it under
   *Settings → Users → OIDC configuration*.
8. **API tokens.** Revoke every token under *Settings → API tokens* and make new ones.
9. **The receivers.** Give each https receiver a new password
   (`sudo haprion-cert-receiver secret <receiver>`) and put it on the receiver. On each rsync or sftp
   receiver, remove the manager's old host key from its `known_hosts` and accept the new one; compare the
   fingerprint with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the manager.
10. **The other secrets it held:** a BMC's account, a blocklist source's password or token, an NDES
    server's challenge. Change each where it is issued, and enter it again.
11. **Passwords.** Change every local account's password under *Settings → Users*, and the password of every
    account on the nodes that has one.

**No usable archive.** Archives are kept for a bounded number of runs per node (14 unless the
*Node backups* page sets another count), and every one may postdate the fault you are recovering
from. Without an archive from before it, install a new node as above.

## Your answers

### 1. Where a replacement node comes from

The restore needs an empty Ubuntu 26.04 or Debian 13 machine installed from its cloud image, one
network interface named like the node's, a temporary address the management host can reach, and
an administrator account with `sudo`.

- Hypervisor or platform: `<...>`
- Image or template, and who keeps it current: `<...>`
- How a VM is created - by hand, by your own automation, by an API: `<...>`
- Temporary address for a new VM, per network (DHCP or static): `<...>`
- Can you snapshot the empty VM before the restore, so a failed attempt is a rollback: `<...>`

The old node and the restored one must never run at the same time: they would carry the same
address and host keys. Decide how the old one is taken out of service: `<...>`

The restore also needs, and these are firewall and mirror questions rather than product ones:

- SSH from the management host to the temporary address: `<...>`
- SSH from the node's own address to the management host, for its pulls: `<...>`
- Package repositories reachable from the new VM - the distribution's, HAProxy's, and Haprion's own
  when the node was installed from it; a site without internet access needs a mirror: `<...>`

### 2. How the management host survives

Everything the nodes fetch comes from the management host. A node can be rebuilt from its archive;
the management host cannot be rebuilt from anything the product keeps.

- How the management host is backed up (VM image, file backup, ...): `<...>`
- How often, and how long it is kept: `<...>`
- Where the node archives (`backup_root` in the runtime policy) are copied off the host: `<...>`
- How that copy is protected. An archive holds password hashes and private SSH keys; a copy needs
  the same protection as the management host itself: `<...>`
- How old may the newest backup of the management host be, and of each node - and how long may a
  cluster run on one node before the second is back: `<...>`
- Where this document is kept. Not only on the management host: it is needed when that host is
  gone: `<...>`

These exist only on the management host. Losing them is not recoverable from the nodes:

| What | Where (defaults) | Without it |
|---|---|---|
| Every published version, and files changed by hand under `core/` and `manual/` | the configuration repositories ([Directory layout](user-manual.md#directory-layout)) | every change since the last copy is gone |
| Work nobody has published: the interface's drafts, saved changes, and saved network and cluster settings | the interface's database, not the repositories | it has to be typed again |
| The runtime policy, the cluster file and the certificate registry | `/etc/haprion/` | the manager no longer knows its clusters, nodes or certificates |
| ACME account key | `/etc/letsencrypt/accounts` | certificates can be issued again, as new certificates, under a new account |
| The DNS profile private key | `/etc/haprion/ui-secrets/dns-profile-keys/` ([The DNS profile key pair](user-manual.md#the-dns-profile-key-pair)) | every stored DNS and NDES profile is unreadable and must be registered again |
| The sign-in helper's private key | `/etc/haprion/oidc/` | the stored OIDC client secret is unreadable and must be entered again |
| BMC accounts | `/etc/haprion/bmc-accounts/` | they must be entered again before the interface can reach a BMC |
| Blocklists and path lists: their addresses, exceptions and passwords or tokens | `/etc/haprion/blocklists/`, `/etc/haprion/path-lists/` and the interface's database | they must be entered again; the nodes keep the last lists they were sent |
| Which virtual patching sources are used, and from where | `/etc/haprion/virtual-patching/` and the interface's database | they must be chosen again |
| Imported and NDES-enrolled keys | `/etc/haprion/certificates/<id>/` | those certificates must be replaced, and every receiver fetches the new ones |
| The management host's SSH identities | the root-owned keys the runtime policy names ([SSH identities](user-manual.md#ssh-identities)) | every node's `authorized_keys` must be rewritten by hand |
| The interface's database dumps | `/var/lib/haprion-ui/dumps/` ([Platform backup installation](user-manual.md#platform-backup-installation)) | accounts, API tokens, unpublished work, history and job records are gone |

After restoring the management host, before restoring any node:

- Check the configuration repositories. A restore that put the history and the draft on different
  paths leaves a link pointing at the old one; `haprion-config-status -c <cluster>` reports it, and
  `git worktree repair` fixes it.
- Check the CLI release. A node restore prepares the node with the node package of the management
  host's own release, and a host restored from an older backup would give the restored node older
  scripts than its neighbour. `/opt/haprion/current/INSTALLATION.json` names the release's
  package (`node_package.version`); it must be the one the nodes were last prepared with, so note
  that at every node roll-out: `<...>`. Node status cannot tell you: it compares a node's scripts
  with that node's own record. After a restore, `dpkg-query -W haprion-node` on both nodes should
  name the same version.
- Decide each job on *Jobs* that is *Held*. They were waiting when the backup was taken and ran at
  the time; nothing runs them until an admin chooses **Run** or **Discard**. A database restored
  without restarting the host needs `sudo haprion-backup after-restore` before the worker starts.
- Before anything outside may call the API again, compare the active API tokens (*Settings → API tokens*)
  with the integrations you mean to have: `<...>`. A token revoked after the backup was taken works
  again, and nothing on a restored host knows that it was revoked. Revoke the ones you are not sure of
  and make new ones. `haprion-backup restore`, which restores the database alone on a running host,
  does this comparison itself.
- End every account's sessions (*Settings → Users*, the account, **End sessions**), or let
  `haprion-backup after-restore` end them all. The restored sessions are the ones of the backup's
  moment, including any that were signed out or revoked since.

### 3. Failing over

- Who may fail a cluster over, and how they are reached: `<...>`
- How traffic is moved off a node before it is replaced (stopping keepalived on it moves the VIP to
  its neighbour): `<...>`
- How you confirm the neighbour carries the traffic before anything is torn down: `<...>`

Both nodes run keepalived as `BACKUP` with `nopreempt`, so a restored node does not take the VIP
back. That is the intended result, not a fault.

**Both nodes lost.** Restore one at a time. The first has no neighbour: once keepalived starts and
hears no one, it takes the VIP, and traffic returns with it. Confirm that before restoring the
second, which then comes up as `BACKUP`.

### 4. After a node is back

- Configuration management run: `<...>`
- Monitoring agent and its registration: `<...>`
- Anything else a new machine gets in your environment: `<...>`
- Take a state backup of the cluster, so the next restore starts from the restored node.

### 5. Rehearsal

A plan that has not been run is a guess. The restore's test mode (`--test`) brings a copy of a node
up under a test hostname, address and VIP, with keepalived masked, next to the production pair.

- How often you rehearse, and on which cluster: `<...>`
- Where the result is written down: `<...>`

## Checklist for a real recovery

- [ ] The management host works, or has been restored first, and its CLI release is the one the
      nodes run (section 2).
- [ ] The node is not suspected compromised ([When the restore is the wrong tool](#when-the-restore-is-the-wrong-tool)).
- [ ] Traffic is on the neighbour, and the neighbour is healthy (`haprion-status -c <cluster>`).
- [ ] A recent archive of the lost node exists (`haprion-list-backups --node <node>`), and you have
      chosen which one.
- [ ] The old node is off and cannot come back by itself.
- [ ] An empty VM with a temporary address is running (section 1).
- [ ] `haprion-node-restore prepare`, paste the line on the VM, `preview`: read every line of the plan.
- [ ] `run`, confirmed with the node's name.
- [ ] `haprion-status -c <cluster>`: the node is `BACKUP` and runs the published version.
- [ ] Your own steps from section 4.
- [ ] A state backup of the cluster.
