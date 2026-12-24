#!/bin/sh
# Volatility 2.6.1, the last version that reads Windows XP's network
# connections, with the Python 2.7 it needs: Ubuntu's own packages of both,
# unpacked into the directory given (nothing is installed).
#
#   tests/vol2_setup.sh DIR     # then run DIR/vol2 -f IMAGE --profile=...
set -eu
mkdir -p "$1/root"
cd "$1"
dir=$(pwd)
pool=http://old-releases.ubuntu.com/ubuntu/pool/universe
get() {
    curl -sSfL --retry 3 -o pkg.deb "$pool/$2"
    echo "$1  pkg.deb" | sha256sum -c --quiet -
    dpkg-deb -x pkg.deb root
    rm pkg.deb
}
get eeb3077c6f95e635468ef15ac0026679bdc25d56260c7b4fe6cc05478dfb0053 \
    v/volatility/volatility_2.6.1-1_all.deb
get ca2306d216217b4351bca09b11990c694a946b24abec73c0e5c68bf84891b0e2 \
    p/python2.7/python2.7-minimal_2.7.18-13ubuntu2_amd64.deb
get c633587a5d37a13fd162270ca11e6ffa70fe407c8204c8f7e102d8910fb558ed \
    p/python2.7/libpython2.7-minimal_2.7.18-13ubuntu2_amd64.deb
get 0b7bf81e30993e8d488d0706f4806d395636ca06cb906a4f4f6cddf5b3cb6425 \
    p/python2.7/libpython2.7-stdlib_2.7.18-13ubuntu2_amd64.deb
get 578d5ee59560a206a4b14342e583a64f1374ef1fe552aabfdf2d7ef8c92d767d \
    p/python-crypto/python-crypto_2.6.1-10_amd64.deb
cat > vol2 <<EOF
#!/bin/sh
PYTHONHOME=$dir/root/usr
PYTHONPATH=$dir/root/usr/lib/python2.7/dist-packages
PYTHONDONTWRITEBYTECODE=1
export PYTHONHOME PYTHONPATH PYTHONDONTWRITEBYTECODE
exec $dir/root/usr/bin/python2.7 -W ignore \\
    $dir/root/usr/share/volatility/vol.py "\$@"
EOF
chmod 0700 vol2
