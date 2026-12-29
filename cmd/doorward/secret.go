package main

import (
	"fmt"
	"os"
	"strings"
)

// secret reads a secret from the variable env or, as Docker and
// Kubernetes mount them, from the file that env_FILE names. It is empty
// when neither is set. An error names the variable, never the value.
func secret(env string) (string, error) {
	value, path := os.Getenv(env), os.Getenv(env+"_FILE")
	if path == "" {
		return value, nil
	}
	if value != "" {
		return "", fmt.Errorf("both %s and %s_FILE are set", env, env)
	}
	b, err := os.ReadFile(path) //nolint:gosec // the operator names the file
	if err != nil {
		return "", fmt.Errorf("%s_FILE: %w", env, err)
	}
	value = strings.TrimRight(string(b), "\r\n")
	if value == "" {
		return "", fmt.Errorf("%s_FILE: %s is empty", env, path)
	}
	return value, nil
}

// secretFor is secret for a part of the configuration that needs one.
func secretFor(what, env string) (string, error) {
	value, err := secret(env)
	if err == nil && value == "" {
		err = fmt.Errorf("neither %s nor %s_FILE is set", env, env)
	}
	if err != nil {
		return "", fmt.Errorf("%s: %w", what, err)
	}
	return value, nil
}
