# Third-party notices

SimuCAT's source, documentation and its synthetic reference ESI fixture are
distributed under the MIT License in [LICENSE](LICENSE).

## Development and verification tools

- **SOEM v1.4.0** (Simple Open EtherCAT Master, OpenEtherCATsociety) — used only
  for L3 integration tests in the Docker/WSL test environment. SOEM is not
  linked into the SimuCAT libraries or CLI. See
  https://github.com/OpenEtherCATsociety/SOEM for its GPL-2.0-based license and
  linking exception.
- **Wireshark/tshark** — optional L2 capture validation tool, GPL-2.0.
- **Docker base image Ubuntu 24.04**, build-essential, cmake, ninja, iproute2,
  net-tools, tcpdump, python3 and ca-certificates — development environment
  components, under their respective licenses.

## Reference fixture

- `devices/esi/lexium18me_reference.xml` is an independently authored,
  synthetic interoperability fixture maintained by SimuCAT contributors under
  the repository's MIT license. It is not a copy of, and does not redistribute,
  the Schneider Electric vendor ESI document. The hardware verification
  procedure may use a locally supplied vendor document without adding it to
  the repository or release archive.
