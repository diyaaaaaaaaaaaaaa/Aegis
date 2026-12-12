# Misconfiguration: "overly open network access".
# The security group allows ALL ports and protocols, but only from
# allowed_cidr (our own IP only, by decision).

terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

resource "aws_vpc" "lab" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = "${var.name_prefix}-vpc", "aegis:logical-id" = "network/vpc" }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = var.subnet_cidr
  map_public_ip_on_launch = false

  tags = { Name = "${var.name_prefix}-subnet", "aegis:logical-id" = "network/subnet" }
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id

  tags = { Name = "${var.name_prefix}-igw", "aegis:logical-id" = "network/internet_gateway" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }

  tags = { Name = "${var.name_prefix}-rt", "aegis:logical-id" = "network/route_table" }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

resource "aws_security_group" "wide_open" {
  name        = "${var.name_prefix}-wide-open-sg"
  description = "Aegis lab: all ports open, restricted to our IP"
  vpc_id      = aws_vpc.lab.id

  tags = { "aegis:misconfig" = "open_network", "aegis:logical-id" = "network/wide_open_sg" }
}

# Fix switch fix-open-security-group (R7-4): the all-ports ingress rule is removed.
resource "aws_vpc_security_group_ingress_rule" "all_from_our_ip" {
  count = contains(var.fixes, "fix-open-security-group") ? 0 : 1

  security_group_id = aws_security_group.wide_open.id
  description       = "All ports and protocols from our IP"
  ip_protocol       = "-1"
  cidr_ipv4         = var.allowed_cidr
}

resource "aws_vpc_security_group_egress_rule" "all_out" {
  security_group_id = aws_security_group.wide_open.id
  description       = "All outbound"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

moved {
  from = aws_vpc_security_group_ingress_rule.all_from_our_ip
  to   = aws_vpc_security_group_ingress_rule.all_from_our_ip[0]
}
