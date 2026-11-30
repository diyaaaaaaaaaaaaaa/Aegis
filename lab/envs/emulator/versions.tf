terraform {
  required_version = ">= 1.13.0"

  # State and plan files hold the lab's secrets (including one real,
  # low-power key), so both are encrypted and unencrypted writes are refused.
  # The passphrase comes only from $env:TF_VAR_state_passphrase in the
  # operator's own window; keep it in a password manager (see lab/README.md).
  encryption {
    key_provider "pbkdf2" "lab" {
      passphrase = var.state_passphrase
    }

    method "aes_gcm" "lab" {
      keys = key_provider.pbkdf2.lab
    }

    state {
      method   = method.aes_gcm.lab
      enforced = true
    }

    plan {
      method   = method.aes_gcm.lab
      enforced = true
    }
  }

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.73.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "3.9.1"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "2.8.1"
    }
  }
}
