package main

import (
	"encoding/json"
	"net/netip"
	"sync"
)

// podIdentity is the enrollment record of a Kubernetes peer that the
// request path needs. It comes from the gateway's own TokenReview at
// registration, never from the agent's request.
type podIdentity struct {
	UID, Namespace, Name, Profile, SubjectKey string
}

// podIdentityIndex maps an enrolled peer IP to its pod. The lock is a
// leaf lock: code that holds it never takes enrollmentMu.
type podIdentityIndex struct {
	mu   sync.RWMutex
	byIP map[netip.Addr]podIdentity
}

func newPodIdentityIndex() *podIdentityIndex {
	return &podIdentityIndex{byIP: map[netip.Addr]podIdentity{}}
}

func parsePeerAddr(ip string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// Set records the pod for ip. An identity without a UID is ignored.
func (x *podIdentityIndex) Set(ip string, id podIdentity) {
	a, ok := parsePeerAddr(ip)
	if x == nil || !ok || id.UID == "" {
		return
	}
	x.mu.Lock()
	x.byIP[a] = id
	x.mu.Unlock()
}

// Get returns the pod for ip.
func (x *podIdentityIndex) Get(ip string) (podIdentity, bool) {
	a, ok := parsePeerAddr(ip)
	if x == nil || !ok {
		return podIdentity{}, false
	}
	x.mu.RLock()
	defer x.mu.RUnlock()
	id, ok := x.byIP[a]
	return id, ok
}

// Delete removes ip and returns the pod it held.
func (x *podIdentityIndex) Delete(ip string) (podIdentity, bool) {
	a, ok := parsePeerAddr(ip)
	if x == nil || !ok {
		return podIdentity{}, false
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	id, ok := x.byIP[a]
	delete(x.byIP, a)
	return id, ok
}

// podIdentityFromMetadata builds the identity from the enrollment
// metadata that the kubernetes_token_review authorizer writes.
func podIdentityFromMetadata(meta map[string]string, profile, subject string) podIdentity {
	return podIdentity{
		UID:        meta["pod_uid"],
		Namespace:  meta["pod_namespace"],
		Name:       meta["pod_name"],
		Profile:    profile,
		SubjectKey: subject,
	}
}

// podIdentityFromPeer reads the identity from a wg_peers enrollment row.
func podIdentityFromPeer(p enrolledPeer) podIdentity {
	var meta map[string]string
	if p.MetadataJSON != "" {
		_ = json.Unmarshal([]byte(p.MetadataJSON), &meta)
	}
	return podIdentityFromMetadata(meta, p.Profile, p.SubjectKey)
}
