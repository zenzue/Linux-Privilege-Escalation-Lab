# PrivEsc Recon Lab (SAFE)
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      sudo bash coreutils findutils grep sed gawk tar rsync less vim nano \
      python3 perl util-linux procps fakeroot ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 1000 -U -s /bin/bash ctf && echo "ctf:ctf" | chpasswd

RUN echo 'flag{You_found_the_sage_w01f}' > /root/flag.txt && \
    chmod 600 /root/flag.txt && chown root:root /root/flag.txt

RUN echo 'Defaults secure_path="/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin"' > /etc/sudoers.d/90-ctf-lab && \
    echo 'Defaults:ctf setenv'                                                 >> /etc/sudoers.d/90-ctf-lab && \
    echo 'Defaults:ctf env_keep += "LD_PRELOAD LD_LIBRARY_PATH PATH"'          >> /etc/sudoers.d/90-ctf-lab && \
    echo 'ctf ALL=(root) NOPASSWD: /usr/bin/tee, /bin/cp, /usr/bin/awk, /usr/bin/python3, /usr/bin/find, /bin/tar, /bin/dd, /usr/bin/rsync' >> /etc/sudoers.d/90-ctf-lab && \
    echo 'ctf ALL=(root) NOEXEC: /usr/bin/less'                                >> /etc/sudoers.d/90-ctf-lab && \
    echo 'ctf ALL=(root) PASSWD: /usr/bin/vim'                                 >> /etc/sudoers.d/90-ctf-lab && \
    echo 'ctf ALL=(root) NOPASSWD: /usr/bin/sudoedit'                          >> /etc/sudoers.d/90-ctf-lab && \
    chmod 0440 /etc/sudoers.d/90-ctf-lab

RUN usermod -L root || true

RUN chmod 4755 /usr/bin/sudo

ENV USER=ctf \
    HOME=/home/ctf \
    TERM=xterm-256color

USER ctf
WORKDIR /home/ctf

CMD ["/bin/bash","-l"]