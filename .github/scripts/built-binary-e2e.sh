#!/bin/sh
# built-binary-e2e.sh COPS
#
# Runs the built program COPS through the workflows that work today, on
# fixtures, and checks the exit code and the facts of the JSON answer: error
# code, kind, rule, gate. It does not read the text for people, which may
# change in any release.
#
# It works in a temporary folder of its own, with its own HOME and
# COPS_HOME, and removes only that. Nothing leaves this machine: the red
# checks look at 127.0.0.1 and at this machine's own address, where a small
# listener answers on port 6379 as Redis does. cops treats the second as
# another machine. There the listener watches every TCP port a red check and
# discovery ask, so it shows both that a refused command connects to none of
# them and that a permitted check arrives. The advisory data is one made-up
# file; none is fetched.
#
# It cannot pass by doing nothing: it counts its checks and compares the
# number with $planned, and every command that cops schema lists must have
# done its work at least once: help, a usage error and a refusal do not
# count. The one exception is update, which would download data; only its
# usage error is checked. A new command needs a check here.
#
# Needs jq, git and python3, the ports in $ports free, and the right to
# listen on 443 (on Linux: sysctl net.ipv4.ip_unprivileged_port_start=443).
# Exit 0: every check passed. Exit 1: one failed, or the script could not run
# to its end. Exit 2: wrong use.
set -eu

planned=48 # the checks below; change it with them

# The ports of the service check, and 443 of the web and tls checks and of
# discovery. A check below fails when the service check asks one more.
ports='443 2375 2376 2379 3000 3306 5432 5672 6379 8001 8080 9000 9090 9092 9200 9443 10250 15672 27017'

usage() {
	echo "usage: built-binary-e2e.sh COPS (the path of the built program)" >&2
	exit 2
}
[ $# -eq 1 ] || usage
case $1 in */*) cops=$1 ;; *) cops=./$1 ;; esac
[ -f "$cops" ] && [ -x "$cops" ] || usage

work=$(mktemp -d "${TMPDIR:-/tmp}/cops-e2e.XXXXXX")
listener=
cleanup() {
	[ -z "$listener" ] || kill "$listener" 2>/dev/null || :
	rm -rf "${work:?}"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

mkdir "$work/home"
export HOME="$work/home" COPS_HOME="$work/cops-home"
export GIT_CONFIG_NOSYSTEM=1
unset COPS_AGENT GIT_DIR GIT_WORK_TREE XDG_CONFIG_HOME
: >"$work/worked"

checks=0
failed=0

# result LABEL STATUS: counts one check; STATUS 0 is a pass.
result() {
	checks=$((checks + 1))
	if [ "$2" -eq 0 ]; then
		echo "ok    $1"
	else
		failed=$((failed + 1))
		echo "FAIL  $1"
	fi
}

# want LABEL EXIT FILTER ARG...: runs cops with ARG... as a program does. It
# must end with EXIT and print one JSON envelope for which the jq FILTER
# holds. A command that answered ok, and not with its help, did its work.
want() {
	label=$1 exit=$2 filter=$3
	shift 3
	code=0
	"$cops" "$@" </dev/null >"$work/out" 2>"$work/err" || code=$?
	bad=0
	[ "$code" -eq "$exit" ] || bad=1
	jq -es "length == 1 and (.[0] | .meta.contract == 1 and ($filter))" "$work/out" >/dev/null 2>"$work/jq" || bad=1
	result "$label" "$bad"
	if [ "$bad" -ne 0 ]; then
		echo "      exit $code, want $exit; want $filter"
		sed 's/^/      /' "$work/jq" "$work/out" "$work/err"
		return
	fi
	case " $* " in *' --help '*) return ;; esac
	jq -r 'select(.ok) | .command' "$work/out" >>"$work/worked"
}

# person LABEL EXIT ANSWER ARG...: runs cops with ARG... at a terminal of its
# own, types ANSWER there, and checks the exit code. ARG... is a command of
# three words, such as red grant add, and a host.
person() {
	label=$1 exit=$2
	shift 2
	code=0
	python3 -I "$work/terminal.py" "$cops" "$@" </dev/null >"$work/out" 2>&1 || code=$?
	bad=0
	[ "$code" -eq "$exit" ] || bad=1
	result "$label" "$bad"
	if [ "$bad" -ne 0 ]; then
		echo "      exit $code, want $exit"
		sed 's/^/      /' "$work/out"
	elif [ "$exit" -eq 0 ]; then
		echo "$2 $3 $4" >>"$work/worked"
	fi
}

# The answer is typed ahead, so this does not read the words of the question.
cat >"$work/terminal.py" <<'PY'
import os, pty, signal, sys

program, answer, args = sys.argv[1], sys.argv[2], sys.argv[3:]
pid, terminal = pty.fork()
if pid == 0:
    os.execv(program, [program] + args)


def late(*_):
    os.kill(pid, signal.SIGKILL)
    sys.exit("terminal.py: no end after 60 seconds")


signal.signal(signal.SIGALRM, late)
signal.alarm(60)
os.write(terminal, answer.encode() + b"\n")
while True:
    try:
        text = os.read(terminal, 4096)
    except OSError:  # Linux says so when the program has ended
        break
    if not text:
        break
    sys.stdout.buffer.write(text)
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
PY

# Answers PING on port 6379 as a Redis without a login does, on loopback and
# on this machine's own address. On the own address it also takes connections
# on the other ports, and closes them at once. There each connection is logged
# by its port, in the order they came at that port, before it is answered or
# closed.
cat >"$work/listener.py" <<'PY'
import os, socket, socketserver, sys, threading

work, ports = sys.argv[1], [int(p) for p in sys.argv[2:]]
# Choosing a route for a datagram socket gives the address and sends nothing.
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.connect(("192.0.2.1", 9))
    own = s.getsockname()[0]
if own.startswith("127."):
    sys.exit("listener.py: this machine has no address but loopback")


class Answer(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        if self.server.server_address[1] == 443:
            # An answer that is not TLS: a port with no HTTPS. One that closes
            # without an answer leaves the web and tls checks not complete.
            try:
                self.request.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")
                self.request.shutdown(socket.SHUT_WR)
                while self.request.recv(4096):
                    pass
            except OSError:
                pass
            return
        if self.server.server_address[1] != 6379:
            return
        try:
            if self.request.recv(64).startswith(b"PING"):
                self.request.sendall(b"+PONG\r\n")
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def process_request(self, request, client):
        address, port = self.server_address
        if address == own:
            with open(os.path.join(work, "hits"), "a") as f:
                f.write("%d\n" % port)
        super().process_request(request, client)


servers = [Server(("127.0.0.1", 6379), Answer)] + [Server((own, p), Answer) for p in ports]
for server in servers:
    threading.Thread(target=server.serve_forever).start()
with open(os.path.join(work, "own.part"), "w") as f:
    f.write(own)
os.rename(os.path.join(work, "own.part"), os.path.join(work, "own"))
PY

# quiet LABEL: nothing has connected to a port of $ports on the own address
# since $work/hits was emptied. It connects to each port once and waits until
# that is answered or closed. The listener logs a port's connections in the
# order they came, so it has then logged any that cops made before. Only the
# ones made here may be there.
quiet() {
	# shellcheck disable=SC2086 # one word for each port
	python3 -I -c '
import socket, sys
for port in sys.argv[2:]:
    with socket.create_connection((sys.argv[1], int(port)), 5) as s:
        try:
            s.sendall(b"PING\r\n")
            s.recv(5)
        except ConnectionError:
            pass  # closed before it was read' "$own" $ports
	# shellcheck disable=SC2086
	printf '%s\n' $ports | sort >"$work/knocks"
	bad=0
	sort "$work/hits" | cmp -s - "$work/knocks" || bad=1
	result "$1" "$bad"
}

# --- version, help, schema, update, usage errors

want "version" 0 '.ok and .command == "version" and (.data.version | length > 0) and (.data | has("commit"))' version
want "--version is version" 0 '.ok and .command == "version" and (.data.version | length > 0)' --version
want "help lists both teams" 0 '.ok and .data.built and (.data.commands | index("blue") != null and index("red") != null)' --help
want "help of a command lists its flags" 0 '.ok and ([.data.flags[].name] | index("--history") != null and index("--advisories") != null)' blue check --help
want "schema lists built commands only" 0 '.ok and (.data.commands | length > 0 and all(.built)) and ([.data.commands[].command] | index("blue check") != null)' schema
cp "$work/out" "$work/schema"
want "schema --coming-soon lists the others too" 0 '.ok and any(.data.commands[]; .built | not)' schema --coming-soon
soon=$(jq -r 'first(.data.commands[] | select(.built | not) | .command)' "$work/out")
# shellcheck disable=SC2086 # a command is several words
want "a command that is coming soon says so" 1 '(.ok | not) and .error.code == "COMING_SOON"' $soon
want "update refuses a flag it does not know" 2 '(.ok | not) and .error.code == "USAGE"' update --no-such-flag
want "an unknown command is a usage error" 2 '(.ok | not) and .error.code == "USAGE" and (.error.hint | length > 0)' no-such-command
want "an unknown flag is a usage error" 2 '(.ok | not) and .error.code == "USAGE"' blue check --no-such-flag
want "a kind of the other team is a usage error" 2 '(.ok | not) and .error.code == "USAGE"' blue check --only tls
want "a folder that is not there is not found" 3 '(.ok | not) and .error.code == "NOT_FOUND"' blue check "$work/no-such-folder"

# --- blue: a clean folder

mkdir "$work/clean"
echo 'hello' >"$work/clean/README.md"
want "a clean folder passes" 0 '.ok and .data.team == "blue" and .data.gate.passed and .data.gate.failed_rules == [] and (.data.findings | length == 0) and .data.left_out == ["dependency"]' \
	blue check "$work/clean" --skip dependency
want "without advisory data the gate fails" 9 '.ok and (.data.gate.passed | not) and .data.gate.failed_rules == ["kind-skipped"]' blue check "$work/clean"
want "scan is check" 0 '.ok and .command == "blue check" and .data.gate.passed' blue scan "$work/clean" --only secret

# --- blue: secrets. The token is made up, and put together here so that no
# text with its shape is in the repository.

body=$(printf 'Q7x%.0s' 1 2 3 4 5 6 7 8 9 10 11 12)
mkdir "$work/leaky"
printf 'value: %s%s\n' 'gh' "p_$body" >"$work/leaky/settings.yaml"
want "a secret fails the gate" 9 '.ok and (.data.gate.passed | not) and .data.gate.failed_rules == ["secret-found", "severity-high"] and any(.data.findings[]; .kind == "secret" and .rule == "github-token" and .locations[0].file == "settings.yaml" and .locations[0].line == 1)' \
	blue check "$work/leaky" --skip dependency
shown=0
if grep -q "$body" "$work/out" "$work/err"; then shown=1; fi
result "the answer does not hold the value of the secret" "$shown"
want "--only checks that kind alone" 9 '.ok and [.data.kinds[].kind] == ["secret"] and .data.gate.failed_rules == ["secret-found", "severity-high"]' blue check "$work/leaky" --only secret
want "--skip leaves the kind out and names it" 0 '.ok and .data.gate.passed and (.data.left_out | sort) == ["dependency", "secret"] and all(.data.kinds[]; .kind != "secret")' \
	blue check "$work/leaky" --skip secret,dependency

# --- blue: the git history

in_repo() { git -C "$work/repo" -c user.name=fixture -c user.email=fixture@example.invalid -c commit.gpgsign=false "$@"; }
git init -q "$work/repo"
cp "$work/leaky/settings.yaml" "$work/repo/settings.yaml"
in_repo add settings.yaml
in_repo commit -q -m 'add settings'
commit=$(in_repo rev-parse HEAD)
echo 'value: none' >"$work/repo/settings.yaml"
in_repo commit -q -a -m 'take the value out'
want "a removed secret is not in the files" 0 '.ok and .data.gate.passed' blue check "$work/repo" --only secret
want "--history finds it, with its commit" 9 '.ok and .data.gate.failed_rules == ["secret-found", "severity-high"] and any(.data.findings[].locations[]; .file == "settings.yaml" and .commit == "'"$commit"'")' \
	blue check "$work/repo" --only secret --history
want "--history needs a repository" 1 '(.ok | not) and .error.code == "HISTORY"' blue check "$work/clean" --only secret --history

# --- blue: packages, looked up in a folder of advisories

mkdir "$work/advisories" "$work/app"
cat >"$work/advisories/GO-2099-0001.json" <<'JSON'
{"id": "GO-2099-0001", "summary": "Made-up flaw in a made-up module",
 "database_specific": {"severity": "HIGH"},
 "affected": [{"package": {"ecosystem": "Go", "name": "example.invalid/fake/mod"},
   "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.5.0"}]}]}]}
JSON
needs() { printf 'module example.invalid/fake/app\n\ngo 1.22\n\nrequire example.invalid/fake/mod %s\n' "$1" >"$work/app/go.mod"; }
needs v1.4.0
want "--advisories finds a vulnerable package" 9 '.ok and .data.gate.failed_rules == ["severity-high"] and any(.data.findings[]; .kind == "dependency" and .rule == "GO-2099-0001" and .severity == "high" and .locations[0].package == "example.invalid/fake/mod" and .locations[0].version == "v1.4.0")' \
	blue check "$work/app" --advisories "$work/advisories"
needs v1.5.0
want "the fixed version passes" 0 '.ok and .data.gate.passed and any(.data.kinds[]; .kind == "dependency" and .status == "ok" and .counts.packages == 1)' \
	blue check "$work/app" --advisories "$work/advisories"

# --- blue: infrastructure and workflow files

mkdir -p "$work/infra/.github/workflows"
printf 'FROM alpine:latest\nRUN echo hi\n' >"$work/infra/Dockerfile"
cat >"$work/infra/.github/workflows/greet.yml" <<'YAML'
on: issues
permissions: {}
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.issue.title }}"
YAML
want "a Dockerfile is checked" 0 '.ok and .data.gate.passed and any(.data.findings[]; .kind == "iac" and .rule == "dockerfile-unpinned-base-image")' blue check "$work/infra" --only iac
want "a workflow file is checked" 9 '.ok and .data.gate.failed_rules == ["severity-high"] and any(.data.findings[]; .kind == "workflow" and .rule == "workflow-script-injection")' blue check "$work/infra" --only workflow

# --- red: this machine, which needs no permission

# shellcheck disable=SC2086 # one word for each port
python3 -I "$work/listener.py" "$work" $ports 2>"$work/listener.err" &
listener=$!
tries=0
until [ -f "$work/own" ]; do
	tries=$((tries + 1))
	if [ "$tries" -gt 100 ] || ! kill -0 "$listener" 2>/dev/null; then
		echo "the listener did not start:" >&2
		cat "$work/listener.err" >&2
		exit 1
	fi
	sleep 0.1
done
own=$(cat "$work/own")

want "a red check of loopback finds the open service" 0 '.ok and .data.team == "red" and .data.gate.passed and ([.data.kinds[] | select(.status == "ok") | .kind] | sort) == ["service", "tls", "web"] and any(.data.findings[]; .kind == "service" and .rule == "redis-no-login" and .severity == "medium" and .locations[0].url == "tcp://127.0.0.1:6379")' \
	red check 127.0.0.1
want "discovery of loopback runs" 0 '.ok and .data.gate.passed and [.data.kinds[] | {kind, status}] == [{kind: "domain", status: "ok"}]' red domain discover 127.0.0.1
want "a red check needs a host" 2 '(.ok | not) and .error.code == "USAGE"' red check
want "a templates folder that is not there is not found" 3 '(.ok | not) and .error.code == "NOT_FOUND"' red check 127.0.0.1 --templates "$work/no-such-folder"

# --- red: another machine, with no person there

refused='(.ok | not) and (has("data") | not) and .error.code == "NEEDS_PERSON"'
: >"$work/hits"
want "a red check of another machine is refused" 6 "$refused" red check "$own"
want "an active check is refused" 6 "$refused" red check "$own" --mode active
want "discovery of another machine is refused" 6 "$refused" red domain discover "$own"
want "saving a permission is refused" 6 "$refused" red grant add "$own"
want "removing a permission is refused" 6 "$refused" red grant remove "$own"
want "no permission was saved" 0 '.ok and .data.grants == []' red grant list
quiet "the refused commands connected to no watched port"

# --- red: another machine, inside a permission a person saved

person "a person who types another name is refused" 6 no red grant add "$own"
saved=0
[ ! -e "$COPS_HOME/grants.json" ] || saved=1
result "that wrote no permission file" "$saved"
want "that saved no permission" 0 '.ok and .data.grants == []' red grant list
person "a person saves a permission" 0 "$own" red grant add "$own"
want "the permission is listed" 0 '.ok and (.data.grants | length == 1) and .data.grants[0].target == "'"$own"'" and .data.grants[0].scope == ["'"$own"'"]' red grant list
: >"$work/hits"
want "the check runs inside the permission" 9 '.ok and .data.gate.failed_rules == ["severity-high"] and any(.data.findings[]; .rule == "redis-no-login" and .locations[0].url == "tcp://'"$own"':6379")' red check "$own"
# cops counts the connections of its service check. When the listener saw as
# many, there is no port it does not watch; and it saw each port it watches.
arrived=$(grep -vxc 443 "$work/hits" || :)
unwatched=0
jq -e --argjson n "$arrived" '[.data.kinds[] | select(.kind == "service") | .counts.requests] == [$n]' "$work/out" >/dev/null || unwatched=1
# shellcheck disable=SC2086 # one word for each port
printf '%s\n' $ports | sort >"$work/watched"
sort -u "$work/hits" | cmp -s - "$work/watched" || unwatched=1
result "the listener saw the check at every port it asks" "$unwatched"
person "a person removes the permission" 0 "$own" red grant remove "$own"
: >"$work/hits"
want "the check is refused again" 6 "$refused" red check "$own"
quiet "that check connected to no watched port"

# --- every built command did its work, but update

jq -r '.data.commands[].command' "$work/schema" | sort -u >"$work/built"
echo update >>"$work/worked" # the exception: it would download data
sort -u "$work/worked" >"$work/worked.sorted"
missing=$(comm -23 "$work/built" "$work/worked.sorted")
[ -s "$work/built" ] || missing="(cops schema lists none)"
none=0
[ -z "$missing" ] || none=1
result "every built command did its work, but update (usage error only)" "$none"
[ -z "$missing" ] || printf '      add a check that succeeds for:\n%s\n' "$missing"

echo "$checks checks ran, $failed failed"
if [ "$checks" -ne "$planned" ]; then
	echo "$planned checks are planned: a check was added or lost; correct it, or planned" >&2
	exit 1
fi
[ "$failed" -eq 0 ]
