resource "aws_iam_policy" "p" {
  policy = jsonencode({
    "Action": "*"
  })
}
