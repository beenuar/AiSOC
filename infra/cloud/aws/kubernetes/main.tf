# AiSOC on EKS in your own account (the Large tier): a VPC with private
# subnets for the nodes and the database, one NAT gateway, an EKS cluster
# with a managed node group and the EBS CSI driver (Kafka and Redis keep
# volumes), and RDS for PostgreSQL with TLS required. Redis, Kafka, the
# ingress and the certificate are put in the cluster by
# infra/cloud/kubernetes/install.sh, whose exact command for this cluster is
# the `install_command` output.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "aws" {
  region = var.region
}

data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  tier      = var.high_availability ? "ha" : "standard"
  name      = "aisoc-${var.name}"
  azs       = slice(data.aws_availability_zones.available.names, 0, 3)
  nodes     = { standard = 3, ha = 6 }
  node_type = { standard = "m7i.2xlarge", ha = "m7i.2xlarge" }
  db_class  = { standard = "db.m7g.xlarge", ha = "db.m7g.2xlarge" }
  vpc_cidr  = "10.40.0.0/16"
}

# ── network ─────────────────────────────────────────────────────────────────

resource "aws_vpc" "aisoc" {
  cidr_block           = local.vpc_cidr
  enable_dns_hostnames = true
  enable_dns_support   = true
  tags                 = { Name = local.name }
}

resource "aws_subnet" "public" {
  count                   = 3
  vpc_id                  = aws_vpc.aisoc.id
  availability_zone       = local.azs[count.index]
  cidr_block              = cidrsubnet(local.vpc_cidr, 8, count.index)
  map_public_ip_on_launch = false
  tags = {
    Name                     = "${local.name}-public-${count.index}"
    "kubernetes.io/role/elb" = "1"
  }
}

resource "aws_subnet" "private" {
  count             = 3
  vpc_id            = aws_vpc.aisoc.id
  availability_zone = local.azs[count.index]
  cidr_block        = cidrsubnet(local.vpc_cidr, 4, count.index + 1)
  tags = {
    Name                              = "${local.name}-private-${count.index}"
    "kubernetes.io/role/internal-elb" = "1"
  }
}

resource "aws_internet_gateway" "aisoc" {
  vpc_id = aws_vpc.aisoc.id
  tags   = { Name = local.name }
}

resource "aws_eip" "nat" {
  domain = "vpc"
  tags   = { Name = "${local.name}-nat" }
}

resource "aws_nat_gateway" "aisoc" {
  allocation_id = aws_eip.nat.id
  subnet_id     = aws_subnet.public[0].id
  tags          = { Name = local.name }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.aisoc.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.aisoc.id
  }
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.aisoc.id
  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.aisoc.id
  }
}

resource "aws_route_table_association" "public" {
  count          = 3
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table_association" "private" {
  count          = 3
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

# ── cluster ─────────────────────────────────────────────────────────────────

data "aws_iam_policy_document" "eks_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["eks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "cluster" {
  name               = "${local.name}-cluster"
  assume_role_policy = data.aws_iam_policy_document.eks_assume.json
}

resource "aws_iam_role_policy_attachment" "cluster" {
  role       = aws_iam_role.cluster.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
}

resource "aws_eks_cluster" "aisoc" {
  name     = local.name
  role_arn = aws_iam_role.cluster.arn

  vpc_config {
    subnet_ids              = aws_subnet.private[*].id
    endpoint_private_access = true
    endpoint_public_access  = true
    public_access_cidrs     = var.api_access_cidrs
  }

  # Whoever applies this can administer the cluster, which is what running
  # the installer next needs. Further people are added as access entries.
  access_config {
    authentication_mode                         = "API_AND_CONFIG_MAP"
    bootstrap_cluster_creator_admin_permissions = true
  }

  depends_on = [aws_iam_role_policy_attachment.cluster]
}

data "aws_iam_policy_document" "node_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "nodes" {
  name               = "${local.name}-nodes"
  assume_role_policy = data.aws_iam_policy_document.node_assume.json
}

# The EBS CSI policy is on the node role so the driver add-on can create the
# volumes Kafka and Redis claim, without a separate OIDC role to set up.
resource "aws_iam_role_policy_attachment" "nodes" {
  for_each = toset([
    "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy",
    "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy",
    "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly",
    "arn:aws:iam::aws:policy/service-role/AmazonEBSCSIDriverPolicy",
  ])
  role       = aws_iam_role.nodes.name
  policy_arn = each.value
}

resource "aws_eks_node_group" "main" {
  cluster_name    = aws_eks_cluster.aisoc.name
  node_group_name = "main"
  node_role_arn   = aws_iam_role.nodes.arn
  subnet_ids      = aws_subnet.private[*].id
  instance_types  = [local.node_type[local.tier]]
  disk_size       = 100

  scaling_config {
    desired_size = local.nodes[local.tier]
    min_size     = local.nodes[local.tier]
    max_size     = local.nodes[local.tier] * 2
  }

  depends_on = [aws_iam_role_policy_attachment.nodes]
}

resource "aws_eks_addon" "ebs_csi" {
  cluster_name = aws_eks_cluster.aisoc.name
  addon_name   = "aws-ebs-csi-driver"
  depends_on   = [aws_eks_node_group.main]
}

# ── database ────────────────────────────────────────────────────────────────

resource "aws_security_group" "db" {
  name   = "${local.name}-db"
  vpc_id = aws_vpc.aisoc.id
  ingress {
    description = "PostgreSQL from inside the VPC"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = [local.vpc_cidr]
  }
}

resource "aws_db_subnet_group" "aisoc" {
  name       = local.name
  subnet_ids = aws_subnet.private[*].id
}

# TLS is refused off, not just offered: the API refuses a connection string
# without sslmode, and the server refuses one without TLS.
resource "aws_db_parameter_group" "aisoc" {
  name   = local.name
  family = "postgres16"
  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }
}

resource "random_password" "db_owner" {
  length  = 32
  special = false
}

resource "aws_db_instance" "aisoc" {
  identifier                = local.name
  engine                    = "postgres"
  engine_version            = "16"
  instance_class            = local.db_class[local.tier]
  allocated_storage         = 100
  max_allocated_storage     = 1000
  storage_type              = "gp3"
  storage_encrypted         = true
  db_name                   = "aisoc"
  username                  = "aisoc"
  password                  = random_password.db_owner.result
  multi_az                  = var.high_availability
  db_subnet_group_name      = aws_db_subnet_group.aisoc.name
  vpc_security_group_ids    = [aws_security_group.db.id]
  parameter_group_name      = aws_db_parameter_group.aisoc.name
  backup_retention_period   = 14
  deletion_protection       = true
  skip_final_snapshot       = false
  final_snapshot_identifier = "${local.name}-final"
  publicly_accessible       = false
}
