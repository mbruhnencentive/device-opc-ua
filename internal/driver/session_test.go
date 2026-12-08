// -*- Mode: Go; indent-tabs-mode: t -*-
//
// Copyright (C) 2018 Canonical Ltd
// Copyright (C) 2018 IOTech Ltd
// Copyright (C) 2021 Schneider Electric
// Copyright (C) 2024 YIQISOFT
//
// SPDX-License-Identifier: Apache-2.0

package driver

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/edgexfoundry/go-mod-core-contracts/v4/clients/logger"
	"github.com/edgexfoundry/go-mod-core-contracts/v4/models"
	"github.com/gopcua/opcua"
	"github.com/gopcua/opcua/ua"
)

type fakeSession struct {
	closes atomic.Int32
}

func (f *fakeSession) Close(context.Context) error {
	f.closes.Add(1)
	return nil
}

func (f *fakeSession) closed() bool {
	return f.closes.Load() > 0
}

type secretFunc func(secretName string, keys ...string) (map[string]string, error)

func (f secretFunc) GetSecret(secretName string, keys ...string) (map[string]string, error) {
	return f(secretName, keys...)
}

func endpointProtocols(endpoint string) map[string]models.ProtocolProperties {
	return map[string]models.ProtocolProperties{
		Protocol: {Endpoint: endpoint},
	}
}

func protocolsWith(endpoint, policy, mode, secret string) map[string]models.ProtocolProperties {
	props := models.ProtocolProperties{Endpoint: endpoint}
	if policy != "" {
		props[Policy] = policy
	}
	if mode != "" {
		props[Mode] = mode
	}
	if secret != "" {
		props[SecretName] = secret
	}
	return map[string]models.ProtocolProperties{Protocol: props}
}

func testDriver() *Driver {
	return &Driver{
		Logger:        &logger.MockLogger{},
		serviceConfig: &ServiceConfig{OPCUAServer: OPCUAServerConfig{DeviceName: "sub", Policy: "None", Mode: "None"}},
	}
}

func (d *Driver) useDialCounter(t *testing.T) *atomic.Int32 {
	t.Helper()
	var dials atomic.Int32
	d.dial = func(context.Context, sessionInfo) (uaSession, error) {
		dials.Add(1)
		return &fakeSession{}, nil
	}
	return &dials
}

func TestSharedSessionClosesOnLastDevice(t *testing.T) {
	d := testDriver()
	dials := d.useDialCounter(t)
	protocols := protocolsWith("opc.tcp://plc:4840", "", "", "opcua/plc")
	if err := d.AddDevice("a", protocols, ""); err != nil {
		t.Fatal(err)
	}
	if err := d.AddDevice("b", protocols, ""); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	first, keyA, err := d.acquire(ctx, "a", protocols)
	if err != nil {
		t.Fatal(err)
	}
	d.endUse(keyA)
	second, keyB, err := d.acquire(ctx, "b", protocols)
	if err != nil {
		t.Fatal(err)
	}
	d.endUse(keyB)
	if first != second {
		t.Fatal("devices with the same key opened two sessions")
	}
	if dials.Load() != 1 {
		t.Fatalf("dials = %d, want 1", dials.Load())
	}

	if err := d.RemoveDevice("a", protocols); err != nil {
		t.Fatal(err)
	}
	if first.(*fakeSession).closed() {
		t.Fatal("removing one device closed the shared session")
	}
	again, keyB, err := d.acquire(ctx, "b", protocols)
	if err != nil {
		t.Fatal(err)
	}
	d.endUse(keyB)
	if again != first {
		t.Fatal("read after removing the other device opened a new session")
	}
	if dials.Load() != 1 {
		t.Fatalf("dials after one removal = %d, want 1", dials.Load())
	}

	if err := d.RemoveDevice("b", protocols); err != nil {
		t.Fatal(err)
	}
	if got := first.(*fakeSession).closes.Load(); got != 1 {
		t.Fatalf("last removal closes = %d, want 1", got)
	}

	_, _, err = d.acquire(ctx, "b", protocols)
	if err != nil {
		t.Fatal(err)
	}
	if dials.Load() != 2 {
		t.Fatalf("dials after last removal = %d, want 2", dials.Load())
	}
}

func TestUpdateDeviceKeepsSessionWhileAnotherDeviceHoldsTheKey(t *testing.T) {
	d := testDriver()
	dials := d.useDialCounter(t)
	shared := protocolsWith("opc.tcp://plc:4840", "", "", "opcua/plc")
	other := protocolsWith("opc.tcp://other:4840", "", "", "opcua/plc")
	if err := d.AddDevice("a", shared, ""); err != nil {
		t.Fatal(err)
	}
	if err := d.AddDevice("b", shared, ""); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	session, key, err := d.acquire(ctx, "a", shared)
	if err != nil {
		t.Fatal(err)
	}
	d.endUse(key)

	if err := d.UpdateDevice("a", other, ""); err != nil {
		t.Fatal(err)
	}
	if session.(*fakeSession).closed() {
		t.Fatal("moving one device closed the session the other device still holds")
	}
	held, key, err := d.acquire(ctx, "b", shared)
	if err != nil {
		t.Fatal(err)
	}
	d.endUse(key)
	if held != session || dials.Load() != 1 {
		t.Fatalf("shared session was replaced, dials=%d", dials.Load())
	}

	moved, _, err := d.acquire(ctx, "a", other)
	if err != nil {
		t.Fatal(err)
	}
	if moved == session || dials.Load() != 2 {
		t.Fatal("updated device did not open its own session")
	}
}

func TestUpdateDeviceSameKeyKeepsSession(t *testing.T) {
	d := testDriver()
	dials := d.useDialCounter(t)
	protocols := endpointProtocols("opc.tcp://plc:4840")
	if err := d.AddDevice("a", protocols, ""); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	session, key, err := d.acquire(ctx, "a", protocols)
	if err != nil {
		t.Fatal(err)
	}
	d.endUse(key)
	if err := d.UpdateDevice("a", protocols, ""); err != nil {
		t.Fatal(err)
	}
	again, key, err := d.acquire(ctx, "a", protocols)
	if err != nil {
		t.Fatal(err)
	}
	d.endUse(key)
	if again != session || session.(*fakeSession).closed() || dials.Load() != 1 {
		t.Fatal("metadata update without a key change recycled the session")
	}
}

func TestInFlightUseDelaysClose(t *testing.T) {
	d := testDriver()
	d.useDialCounter(t)
	protocols := endpointProtocols("opc.tcp://plc:4840")
	if err := d.AddDevice("a", protocols, ""); err != nil {
		t.Fatal(err)
	}
	session, key, err := d.acquire(context.Background(), "a", protocols)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.RemoveDevice("a", protocols); err != nil {
		t.Fatal(err)
	}
	if session.(*fakeSession).closed() {
		t.Fatal("session closed while a command was in flight")
	}
	d.endUse(key)
	if got := session.(*fakeSession).closes.Load(); got != 1 {
		t.Fatalf("closes after the command = %d, want 1", got)
	}
}

func TestStopClosesEachSessionOnce(t *testing.T) {
	d := testDriver()
	d.useDialCounter(t)
	firstProtocols := endpointProtocols("opc.tcp://one:4840")
	secondProtocols := endpointProtocols("opc.tcp://two:4840")
	if err := d.AddDevice("a", firstProtocols, ""); err != nil {
		t.Fatal(err)
	}
	if err := d.AddDevice("b", secondProtocols, ""); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	first, keyA, err := d.acquire(ctx, "a", firstProtocols)
	if err != nil {
		t.Fatal(err)
	}
	d.endUse(keyA)
	second, keyB, err := d.acquire(ctx, "b", secondProtocols)
	if err != nil {
		t.Fatal(err)
	}
	d.endUse(keyB)
	if err := d.Stop(true); err != nil {
		t.Fatal(err)
	}
	if first.(*fakeSession).closes.Load() != 1 || second.(*fakeSession).closes.Load() != 1 {
		t.Fatalf("stop closes = %d and %d, want 1 and 1", first.(*fakeSession).closes.Load(), second.(*fakeSession).closes.Load())
	}
	if err := d.Stop(true); err != nil {
		t.Fatal(err)
	}
	if first.(*fakeSession).closes.Load() != 1 || second.(*fakeSession).closes.Load() != 1 {
		t.Fatal("second stop closed a session again")
	}
}

func TestListenerEndDoesNotCloseSharedSession(t *testing.T) {
	d := testDriver()
	d.serviceConfig.OPCUAServer.DeviceName = "a"
	d.useDialCounter(t)
	protocols := endpointProtocols("opc.tcp://plc:4840")
	if err := d.AddDevice("a", protocols, ""); err != nil {
		t.Fatal(err)
	}
	if err := d.AddDevice("b", protocols, ""); err != nil {
		t.Fatal(err)
	}
	// The listener holds one in-flight use and releases it on cancel. It does not Close.
	session, key, err := d.acquire(context.Background(), "a", protocols)
	if err != nil {
		t.Fatal(err)
	}
	d.cleanup()
	d.endUse(key)
	if session.(*fakeSession).closed() {
		t.Fatal("ending the subscription listener closed the shared read session")
	}
}

func TestAnonymousDoesNotReadSecret(t *testing.T) {
	d := testDriver()
	d.secrets = secretFunc(func(string, ...string) (map[string]string, error) {
		t.Fatal("anonymous session read the secret store")
		return nil, nil
	})
	if _, err := d.authOptions(nil, sessionInfo{}); err != nil {
		t.Fatal(err)
	}
}

func TestSecretNameReadsUsernamePassword(t *testing.T) {
	d := testDriver()
	var gotName string
	d.secrets = secretFunc(func(secretName string, keys ...string) (map[string]string, error) {
		gotName = secretName
		if len(keys) != 2 || keys[0] != usernameKey || keys[1] != passwordKey {
			t.Fatalf("secret keys = %v", keys)
		}
		return map[string]string{usernameKey: "alice", passwordKey: "secret"}, nil
	})
	if _, err := d.authOptions(&ua.EndpointDescription{}, sessionInfo{SecretName: "opcua/plc"}); err != nil {
		t.Fatal(err)
	}
	if gotName != "opcua/plc" {
		t.Fatalf("secret name = %s", gotName)
	}
}

func TestUserCertSecretReadsCertificateAndPrivateKey(t *testing.T) {
	certPEM, keyPEM, certDER, key := testUserIdentity(t)
	d := testDriver()
	d.serviceConfig.OPCUAServer.CertFile = "missing-application-cert.pem"
	d.serviceConfig.OPCUAServer.KeyFile = "missing-application-key.pem"
	var gotName string
	d.secrets = secretFunc(func(secretName string, keys ...string) (map[string]string, error) {
		gotName = secretName
		if len(keys) != 2 || keys[0] != certificateKey || keys[1] != privateKeyKey {
			t.Fatalf("secret keys = %v", keys)
		}
		return map[string]string{certificateKey: certPEM, privateKeyKey: keyPEM}, nil
	})

	got := captureAuth(t)
	opts, err := d.authOptions(certificateEndpoint("user-cert"), sessionInfo{
		Endpoint:       "opc.tcp://plc:4840",
		UserCertSecret: "opcua/user-cert",
	})
	if err != nil {
		t.Fatal(err)
	}
	if gotName != "opcua/user-cert" {
		t.Fatalf("secret name = %s", gotName)
	}
	if !bytes.Equal(got.cert, certDER) {
		t.Fatal("AuthCertificate did not receive the DER certificate")
	}
	if bytes.Equal(got.cert, []byte(certPEM)) {
		t.Fatal("AuthCertificate received the PEM text")
	}
	if got.key == nil || !got.key.Equal(key) {
		t.Fatal("AuthPrivateKey did not receive the PKCS#1 key")
	}
	if got.token != ua.UserTokenTypeCertificate {
		t.Fatalf("user token type = %s", got.token)
	}
	if len(opts) != 3 {
		t.Fatalf("auth options = %d, want certificate, key, and endpoint security", len(opts))
	}
	if _, err := opcua.ApplyConfig(opts...); err != nil {
		t.Fatal(err)
	}
}

func TestUserCertSecretRequiresCertificateUserToken(t *testing.T) {
	d := testDriver()
	d.secrets = secretFunc(func(string, ...string) (map[string]string, error) {
		t.Fatal("secret store was read for an endpoint without a Certificate user token")
		return nil, nil
	})
	got := captureAuth(t)
	info := sessionInfo{Endpoint: "opc.tcp://plc:4840", UserCertSecret: "opcua/user-cert"}
	endpoints := []*ua.EndpointDescription{
		nil,
		{},
		{UserIdentityTokens: []*ua.UserTokenPolicy{
			{PolicyID: "anon", TokenType: ua.UserTokenTypeAnonymous},
			{PolicyID: "user", TokenType: ua.UserTokenTypeUserName},
		}},
	}
	for _, ep := range endpoints {
		got.securityCalled = false
		if _, err := d.authOptions(ep, info); err == nil {
			t.Fatal("missing Certificate user token was accepted")
		}
		if got.securityCalled {
			t.Fatal("SecurityFromEndpoint ran without a Certificate user token")
		}
	}
}

func TestUserIdentitySecretsAreMutuallyExclusive(t *testing.T) {
	d := testDriver()
	endpoint := "opc.tcp://plc:4840"
	cases := []models.ProtocolProperties{
		{Endpoint: endpoint, SecretName: "opcua/user", UserCertSecret: "opcua/cert"},
		{Endpoint: endpoint, SecretName: "opcua/user", IssuedTokenSecret: "opcua/token"},
		{Endpoint: endpoint, UserCertSecret: "opcua/cert", IssuedTokenSecret: "opcua/token"},
		{Endpoint: endpoint, SecretName: "opcua/user", UserCertSecret: "opcua/cert", IssuedTokenSecret: "opcua/token"},
	}
	for _, props := range cases {
		protocols := map[string]models.ProtocolProperties{Protocol: props}
		if _, err := d.sessionInfo(protocols); err == nil {
			t.Fatalf("accepted identity properties %v", props)
		}
	}
	if _, err := d.authOptions(certificateEndpoint("user-cert"), sessionInfo{
		SecretName:     "opcua/user",
		UserCertSecret: "opcua/cert",
	}); err == nil {
		t.Fatal("auth options accepted both username and certificate secrets")
	}
}

func TestUserCertSecretSessionKeyDiffersFromUsername(t *testing.T) {
	d := testDriver()
	endpoint := "opc.tcp://plc:4840"
	userProtocols := protocolsWith(endpoint, "None", "None", "opcua/plc")
	certProtocols := protocolsWith(endpoint, "None", "None", "")
	certProtocols[Protocol][UserCertSecret] = "opcua/plc"
	otherCert := protocolsWith(endpoint, "None", "None", "")
	otherCert[Protocol][UserCertSecret] = "opcua/other"

	userInfo, err := d.sessionInfo(userProtocols)
	if err != nil {
		t.Fatal(err)
	}
	certInfo, err := d.sessionInfo(certProtocols)
	if err != nil {
		t.Fatal(err)
	}
	otherInfo, err := d.sessionInfo(otherCert)
	if err != nil {
		t.Fatal(err)
	}
	if userInfo.SecretName != "opcua/plc" || userInfo.UserCertSecret != "" {
		t.Fatalf("username identity = %+v", userInfo)
	}
	if certInfo.UserCertSecret != "opcua/plc" || certInfo.SecretName != "" {
		t.Fatalf("certificate identity = %+v", certInfo)
	}
	if userInfo.Key() == certInfo.Key() {
		t.Fatal("username and certificate sessions share a key")
	}
	if certInfo.Key() == otherInfo.Key() {
		t.Fatal("different user certificates share a key")
	}

	var dials atomic.Int32
	d.dial = func(context.Context, sessionInfo) (uaSession, error) {
		dials.Add(1)
		return &fakeSession{}, nil
	}
	ctx := context.Background()
	if _, _, err := d.acquire(ctx, "user", userProtocols); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.acquire(ctx, "cert", certProtocols); err != nil {
		t.Fatal(err)
	}
	again, _, err := d.acquire(ctx, "cert-again", certProtocols)
	if err != nil {
		t.Fatal(err)
	}
	if again == nil || dials.Load() != 2 {
		t.Fatalf("dials = %d, want 2", dials.Load())
	}
}

func TestUserCertSecretRejectsInvalidMaterial(t *testing.T) {
	certPEM, keyPEM, _, key := testUserIdentity(t)
	_, otherPEM, _, _ := testUserIdentity(t)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.CreateCertificate(rand.Reader, userCertTemplate(), userCertTemplate(), &ecKey.PublicKey, ecKey)
	if err != nil {
		t.Fatal(err)
	}
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ecDER}))

	d := testDriver()
	cases := []struct {
		name string
		data map[string]string
	}{
		{name: "missing certificate", data: map[string]string{privateKeyKey: keyPEM}},
		{name: "missing private key", data: map[string]string{certificateKey: certPEM}},
		{name: "not pem", data: map[string]string{certificateKey: "nope", privateKeyKey: keyPEM}},
		{name: "pkcs8", data: map[string]string{certificateKey: certPEM, privateKeyKey: pkcs8PEM}},
		{name: "mismatched key", data: map[string]string{certificateKey: certPEM, privateKeyKey: otherPEM}},
		{name: "ec certificate", data: map[string]string{certificateKey: ecPEM, privateKeyKey: keyPEM}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d.secrets = secretFunc(func(string, ...string) (map[string]string, error) {
				return tc.data, nil
			})
			_, err := d.authOptions(certificateEndpoint("user-cert"), sessionInfo{
				Endpoint:       "opc.tcp://plc:4840",
				UserCertSecret: "opcua/user-cert",
			})
			if err == nil {
				t.Fatal("invalid user certificate was accepted")
			}
		})
	}

	d.secrets = secretFunc(func(string, ...string) (map[string]string, error) {
		return nil, errors.New("store down")
	})
	if _, err := d.authOptions(certificateEndpoint("user-cert"), sessionInfo{
		Endpoint:       "opc.tcp://plc:4840",
		UserCertSecret: "opcua/user-cert",
	}); err == nil {
		t.Fatal("secret store error was ignored")
	}
}

func TestServicePolicyIsFallback(t *testing.T) {
	d := testDriver()
	d.serviceConfig.OPCUAServer.Policy = "Basic256Sha256"
	d.serviceConfig.OPCUAServer.Mode = "SignAndEncrypt"
	d.serviceConfig.OPCUAServer.CertFile = "cert.pem"
	d.serviceConfig.OPCUAServer.KeyFile = "key.pem"
	info, err := d.sessionInfo(endpointProtocols("opc.tcp://plc:4840"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Policy != "Basic256Sha256" || info.Mode != "SignAndEncrypt" || info.SecretName != "" || info.UserCertSecret != "" {
		t.Fatalf("fallback info = %+v", info)
	}
	overridden, err := d.sessionInfo(protocolsWith("opc.tcp://plc:4840", "None", "None", ""))
	if err != nil {
		t.Fatal(err)
	}
	if overridden.Policy != "None" || overridden.Mode != "None" {
		t.Fatalf("device policy did not override the service config: %+v", overridden)
	}
}

func TestNonStringProtocolPropertyIsRejected(t *testing.T) {
	d := testDriver()
	for _, key := range []string{Policy, Mode, SecretName, UserCertSecret, IssuedTokenSecret} {
		protocols := endpointProtocols("opc.tcp://plc:4840")
		protocols[Protocol][key] = 123
		if _, err := d.sessionInfo(protocols); err == nil {
			t.Fatalf("%s accepted a non-string value", key)
		}
	}
	protocols := endpointProtocols("opc.tcp://plc:4840")
	protocols[Protocol][SecretName] = ""
	protocols[Protocol][UserCertSecret] = ""
	protocols[Protocol][IssuedTokenSecret] = ""
	info, err := d.sessionInfo(protocols)
	if err != nil {
		t.Fatal(err)
	}
	if info.SecretName != "" || info.UserCertSecret != "" || info.Policy != "None" || info.Mode != "None" {
		t.Fatalf("empty property was not treated as unset: %+v", info)
	}
}

func TestSecondDropReplacesBrokenSession(t *testing.T) {
	d := testDriver()
	var sessions []*fakeSession
	d.dial = func(context.Context, sessionInfo) (uaSession, error) {
		session := &fakeSession{}
		sessions = append(sessions, session)
		return session, nil
	}
	protocols := endpointProtocols("opc.tcp://plc:4840")
	if err := d.AddDevice("listener", protocols, ""); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	first, key, err := d.acquire(ctx, "listener", protocols)
	if err != nil {
		t.Fatal(err)
	}
	d.dropSession(key)
	second, key, err := d.acquire(ctx, "listener", protocols)
	if err != nil {
		t.Fatal(err)
	}
	if second == first {
		t.Fatal("dial did not replace the dropped session")
	}
	d.dropSession(key)
	third, key, err := d.acquire(ctx, "listener", protocols)
	if err != nil {
		t.Fatal(err)
	}
	if third == first || third == second {
		t.Fatal("second transport failure reused a dead session")
	}
	d.endUse(key)
	d.endUse(key)
	d.endUse(key)
	if sessions[0].closes.Load() != 1 || sessions[1].closes.Load() != 1 {
		t.Fatalf("retired sessions closes = %d and %d, want 1 and 1", sessions[0].closes.Load(), sessions[1].closes.Load())
	}
	if sessions[2].closed() {
		t.Fatal("live replacement was closed while the device still holds it")
	}
}

func TestCleanupCancelsTheInstalledListener(t *testing.T) {
	d := testDriver()
	ctx, ok := d.installListenerContext()
	if !ok {
		t.Fatal("listener context was not installed")
	}
	d.cleanup()
	if ctx.Err() == nil {
		t.Fatal("cleanup left the listener context active")
	}
	d.cleanup()
}

func TestStoppedServiceDiscardsNewListener(t *testing.T) {
	d := testDriver()
	d.mu.Lock()
	d.stopped = true
	d.mu.Unlock()
	if _, ok := d.installListenerContext(); ok {
		t.Fatal("stopped service installed a listener")
	}
	d.mu.Lock()
	stored := d.ctxCancel != nil
	d.mu.Unlock()
	if stored {
		t.Fatal("stopped service stored a cancel function")
	}
}

func TestReplacingListenerCancelsThePreviousOne(t *testing.T) {
	d := testDriver()
	first, ok := d.installListenerContext()
	if !ok {
		t.Fatal("first listener was not installed")
	}
	second, ok := d.installListenerContext()
	if !ok {
		t.Fatal("replacement listener was not installed")
	}
	if first.Err() == nil {
		t.Fatal("previous listener stayed active")
	}
	if second.Err() != nil {
		t.Fatal("replacement listener was cancelled by the install")
	}
	d.cleanup()
	if second.Err() == nil {
		t.Fatal("cleanup did not cancel the replacement listener")
	}
}

type capturedAuth struct {
	cert           []byte
	key            *rsa.PrivateKey
	token          ua.UserTokenType
	securityCalled bool
}

func captureAuth(t *testing.T) *capturedAuth {
	t.Helper()
	origCert := authCertificateOption
	origKey := authPrivateKeyOption
	origSec := securityFromEndpointOption
	got := &capturedAuth{}
	authCertificateOption = func(cert []byte) opcua.Option {
		got.cert = append([]byte(nil), cert...)
		return origCert(cert)
	}
	authPrivateKeyOption = func(key *rsa.PrivateKey) opcua.Option {
		got.key = key
		return origKey(key)
	}
	securityFromEndpointOption = func(ep *ua.EndpointDescription, token ua.UserTokenType) opcua.Option {
		got.securityCalled = true
		got.token = token
		return origSec(ep, token)
	}
	t.Cleanup(func() {
		authCertificateOption = origCert
		authPrivateKeyOption = origKey
		securityFromEndpointOption = origSec
	})
	return got
}

func certificateEndpoint(policyID string) *ua.EndpointDescription {
	return &ua.EndpointDescription{
		EndpointURL:       "opc.tcp://plc:4840",
		SecurityPolicyURI: ua.SecurityPolicyURINone,
		SecurityMode:      ua.MessageSecurityModeNone,
		UserIdentityTokens: []*ua.UserTokenPolicy{
			{PolicyID: "anonymous", TokenType: ua.UserTokenTypeAnonymous},
			{PolicyID: policyID, TokenType: ua.UserTokenTypeCertificate},
		},
	}
}

func userCertTemplate() *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "opcua-user"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
}

func testUserIdentity(t *testing.T) (certPEM, keyPEM string, certDER []byte, key *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certDER, err = x509.CreateCertificate(rand.Reader, userCertTemplate(), userCertTemplate(), &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	return certPEM, keyPEM, certDER, key
}
