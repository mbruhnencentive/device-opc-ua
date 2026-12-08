// -*- Mode: Go; indent-tabs-mode: t -*-
//
// Copyright (C) 2021 Schneider Electric
// Copyright (C) 2024 YIQISOFT
//
// SPDX-License-Identifier: Apache-2.0

package driver

const (
	// CustomConfigSectionName is the name of the configuration options
	// section in /cmd/res/configuration.toml
	CustomConfigSectionName = "OPCUAServer"
	// WritableInfoSectionName is the Writable section key
	WritableInfoSectionName = CustomConfigSectionName + "/Writable"
)

const (
	// NODE id attribute
	NODE = "nodeId"
	// OBJECT node id attribute
	OBJECT = "objectId"
	// METHOD node id attribute
	METHOD = "methodId"
	// INPUTMAP attribute
	INPUTMAP = "inputMap"
)

const (
	// Protocol is the supported device protocol
	Protocol = "opcua"
	// Endpoint is a constant string
	Endpoint = "Endpoint"
	// Policy overrides OPCUAServer.Policy for this device when set.
	Policy = "Policy"
	// Mode overrides OPCUAServer.Mode for this device when set.
	Mode = "Mode"
	// SecretName is the secret-store path whose keys are username and password.
	// Empty means this device does not use a username identity.
	SecretName = "SecretName"
	// UserCertSecret is the secret-store path whose keys are certificate and privateKey.
	// certificate is PEM. privateKey is PEM RSA PKCS#1. Empty means this device
	// does not use a certificate user identity. It is not CertFile or KeyFile.
	UserCertSecret = "UserCertSecret"
	// IssuedTokenSecret is the protocol property for an issued user token.
	// It is mutually exclusive with SecretName and UserCertSecret. The token
	// itself is not read here.
	IssuedTokenSecret = "IssuedTokenSecret"
)

const (
	usernameKey    = "username"
	passwordKey    = "password"
	certificateKey = "certificate"
	privateKeyKey  = "privateKey"
)
