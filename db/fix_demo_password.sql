UPDATE sqli_lab.users
SET password_hash = FROM_BASE64(
  'JDJ5JDEwJFB3VXd4eXhMOTcySm0xOHUxTjBUQXVMdDE3ZXoveTdwWVM5bWdLMjh3RnRpVWNFejJkV24y'
)
WHERE username IN ('demo', 'alice');
