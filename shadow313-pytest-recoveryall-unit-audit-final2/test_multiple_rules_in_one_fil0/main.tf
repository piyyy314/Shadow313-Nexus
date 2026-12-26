resource "aws_s3_bucket" "b" {
  acl = "public-read"
}
resource "aws_db_instance" "db" {
  password = "hardcoded"
  storage_encrypted = false
}
