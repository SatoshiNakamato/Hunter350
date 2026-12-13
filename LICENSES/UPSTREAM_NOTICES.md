# Third-party upstream notices

Hunter350 invokes the following separately maintained upstream executables. Their source code is not copied into the Python package; pinned releases are built in the production Docker image. Exact upstream license files are copied into the image at `/usr/share/licenses/hunter350-upstream/`.

| Component | Version | License | Upstream |
|---|---:|---|---|
| ProjectDiscovery Katana | 1.9.0 | MIT | https://github.com/projectdiscovery/katana |
| ProjectDiscovery Subfinder | 2.17.0 | MIT | https://github.com/projectdiscovery/subfinder |
| ProjectDiscovery httpx | 1.13.1 | MIT | https://github.com/projectdiscovery/httpx |
| ProjectDiscovery tlsx | 1.4.0 | MIT | https://github.com/projectdiscovery/tlsx |
| OWASP Amass | 5.1.1 | Apache-2.0 | https://github.com/owasp-amass/amass |

ProjectDiscovery MIT copyright notices are retained in the exact LICENSE.md files copied from each pinned Go module during the Docker build. OWASP Amass's full Apache-2.0 license and its copyright notice are likewise copied from the pinned module. Amass may contain subcomponents with separate licenses; consult the upstream repository's notices for those dependencies.

Hunter350's integration code is original adapter code. It invokes the upstream command-line interfaces without vendoring or modifying their implementations. Each upstream tool's output is treated as a lead or inventory record, never report-grade proof.
