# Intentionally unsafe demo. Do not apply this configuration.
resource "aws_security_group_rule" "demo_ssh" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
