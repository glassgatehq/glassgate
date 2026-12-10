terraform {
  required_version = ">= 1.6.0"
  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "~> 1.49"
    }
  }
}

variable "hcloud_token" {
  type      = string
  sensitive = true
}

variable "ssh_key_name" {
  type = string
}

variable "admin_cidr" {
  type        = string
  description = "Owner VPN or static IP CIDR for SSH/admin access (e.g. 203.0.113.10/32)"
}

variable "location" {
  type    = string
  default = "fsn1" # Hetzner Germany (Falkenstein)
}

provider "hcloud" {
  token = var.hcloud_token
}

resource "hcloud_firewall" "glassgate_fw" {
  name = "glassgate-edge-fw"

  rule {
    direction  = "in"
    protocol   = "tcp"
    port       = "443"
    source_ips = ["0.0.0.0/0", "::/0"]
  }

  rule {
    direction  = "in"
    protocol   = "tcp"
    port       = "80"
    source_ips = ["0.0.0.0/0", "::/0"]
  }

  rule {
    direction  = "in"
    protocol   = "tcp"
    port       = "22"
    source_ips = [var.admin_cidr]
  }
}

resource "hcloud_server" "glassgate_host" {
  name         = "glassgate-de-01"
  image        = "ubuntu-24.04"
  server_type  = "cpx31"
  location     = var.location
  ssh_keys     = [var.ssh_key_name]
  firewall_ids = [hcloud_firewall.glassgate_fw.id]
}

output "server_ipv4" {
  value = hcloud_server.glassgate_host.ipv4_address
}
