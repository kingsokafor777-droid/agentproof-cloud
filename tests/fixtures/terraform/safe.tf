resource "aws_security_group_rule" "private_ssh" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["10.10.0.0/16"]
}

resource "aws_s3_bucket_acl" "private_bucket" {
  bucket = "example"
  acl    = "private"
}

resource "aws_iam_policy" "scoped_read" {
  name   = "example-read"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:GetObject"], Resource = "arn:aws:s3:::example/*" }]
  })
}
