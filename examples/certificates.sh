#!/bin/sh
set -eu
umask 077
dir=${1:?provide an empty output directory}
mkdir -p "$dir"
cd "$dir"
if [ -n "$(ls -A)" ]; then
  printf '%s\n' 'Certificate directory must be empty.' >&2
  exit 1
fi
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=Doqx-Test-CA \
  -addext basicConstraints=critical,CA:TRUE -keyout ca-key.pem -out ca.pem
openssl req -new -newkey rsa:2048 -nodes -subj /CN=localhost \
  -keyout server-key.pem -out server.csr
cat > server.ext <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EXT
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca-key.pem -set_serial 1 \
  -days 2 -extfile server.ext -out server.pem
if [ "${DOQX_EXPIRED_CERT:-0}" = 1 ]; then
  touch index.txt
  printf '02\n' > serial
  cat > ca.conf <<'CONF'
[ca]
default_ca = fixture
[fixture]
database = index.txt
serial = serial
new_certs_dir = .
certificate = ca.pem
private_key = ca-key.pem
default_md = sha256
policy = fixture_policy
[fixture_policy]
commonName = supplied
CONF
  { printf '[server]\n'; cat server.ext; } > expired.ext
  openssl ca -batch -config ca.conf -extfile expired.ext -extensions server \
    -startdate 20000101000000Z -enddate 20010101000000Z -in server.csr -out expired.pem
  rm -f index.txt index.txt.attr index.txt.attr.old index.txt.old serial serial.old ca.conf 02.pem expired.ext
fi
rm server.csr server.ext
