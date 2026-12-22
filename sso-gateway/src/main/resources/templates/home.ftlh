<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>SSO Gateway Home</title>
</head>
<body>
<h1>This is gateway home page</h1>
<#if csrfToken??>
<form method="post" action="/logout">
    <input type="hidden" name="${csrfParameter}" value="${csrfToken}">
    <button type="submit">Log out</button>
</form>
</#if>
</body>
</html>