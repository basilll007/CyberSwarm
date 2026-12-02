# CyberSwarm attacker workstation (simulated). Recon-only tooling via an SSH gate.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server python3 iptables iproute2 \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /etc/ssh/ssh_host_* /etc/ssh/sshd_config.d/*.conf

# Unprivileged agent account: no password (`*` = no valid password, not locked).
RUN useradd --create-home --shell /bin/sh agent && usermod -p '*' agent

COPY sshd_config /etc/ssh/sshd_config
COPY gate.py setup_container.py firewall.sh entrypoint.sh /opt/cyberswarm/
RUN sed -i 's/\r$//' /opt/cyberswarm/* /etc/ssh/sshd_config \
 && chmod 0755 /opt/cyberswarm/firewall.sh /opt/cyberswarm/entrypoint.sh \
 && chmod 0644 /opt/cyberswarm/gate.py /opt/cyberswarm/setup_container.py \
 && chown -R root:root /opt/cyberswarm

EXPOSE 22
ENTRYPOINT ["/opt/cyberswarm/entrypoint.sh"]
