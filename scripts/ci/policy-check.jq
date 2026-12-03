# Passes only Andaru's signature policy for namespace $ns and its mirror $mirror: reject by default; under $ns exactly
# two docker scopes, $ns requiring the release key and $ns/andaru-nightly the nightly key; under $mirror exactly its two
# repositories, each requiring the key of the $ns repository it mirrors and that repository's name, as the mirror holds
# that repository's signatures; no other scope anywhere requiring a signature.
def signed($key; $identity): . == [{"type": "sigstoreSigned", "keyPath": $key, "signedIdentity": $identity}];
def scopes($prefix): [.transports.docker | keys[] | select(. == $prefix or startswith($prefix + "/"))];
def exact($repository): {"type": "exactRepository", "dockerRepository": $repository};
.default == [{"type": "reject"}]
and scopes($ns) == [$ns, $ns + "/andaru-nightly"]
and (.transports.docker[$ns] | signed("/etc/pki/containers/andaru.pub"; {"type": "matchRepository"}))
and (.transports.docker[$ns + "/andaru-nightly"] | signed("/etc/pki/containers/andaru-nightly.pub"; {"type": "matchRepository"}))
and scopes($mirror) == [$mirror + "/andaru", $mirror + "/andaru-nightly"]
and (.transports.docker[$mirror + "/andaru"] | signed("/etc/pki/containers/andaru.pub"; exact($ns + "/andaru")))
and (.transports.docker[$mirror + "/andaru-nightly"] | signed("/etc/pki/containers/andaru-nightly.pub"; exact($ns + "/andaru-nightly")))
and ([.transports[][][] | select(.type == "sigstoreSigned")] | length == 4)
