# Plain-HTTP listener: redirect to HTTPS. The image default assumes HTTPS on 443;
# nethric-ai mounts a rendered copy with the configured port over this file.
return 308 https://$host$request_uri;
