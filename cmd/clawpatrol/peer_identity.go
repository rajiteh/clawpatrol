package main

import (
	"encoding/json"
	"log"
	"maps"
)

// peerIdentity is what enrollment recorded for an enrolled peer. The
// authorizer verified it at registration. It never comes from the
// requests that the workload sends through the tunnel, so the workload
// cannot claim another identity. The Metadata keys depend on the
// authorizer type.
//
// The onboard registry holds it by peer IP, next to the peer's profile,
// and ForgetIP removes both when the peer goes. A request carries only
// its source IP, and WireGuard accepts a source IP only from the peer
// key that holds it, so the IP names one peer while that peer holds it.
type peerIdentity struct {
	AuthorizerType string
	AuthorizerName string
	SubjectKey     string
	Metadata       map[string]string
}

// peerIdentityFromEnrollment builds the identity at registration.
func peerIdentityFromEnrollment(a enrollmentAuthorizer, id enrollmentIdentity) peerIdentity {
	return peerIdentity{
		AuthorizerType: a.Type(),
		AuthorizerName: a.Name(),
		SubjectKey:     id.SubjectKey,
		Metadata:       maps.Clone(id.Metadata),
	}
}

// peerIdentityFromPeer reads the identity from a wg_peers enrollment row.
func peerIdentityFromPeer(p enrolledPeer) peerIdentity {
	var meta map[string]string
	if p.MetadataJSON != "" {
		if err := json.Unmarshal([]byte(p.MetadataJSON), &meta); err != nil {
			log.Printf("enrollment: peer %s subject %s: ERROR: cannot read metadata_json: %v; the peer has no metadata", p.PeerIP, p.SubjectKey, err)
			meta = nil
		}
	}
	return peerIdentity{
		AuthorizerType: p.AuthorizerType,
		AuthorizerName: p.AuthorizerName,
		SubjectKey:     p.SubjectKey,
		Metadata:       meta,
	}
}
