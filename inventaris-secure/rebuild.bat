docker rm -f inventaris
docker build -t inventaris-secure .
docker run -d --name inventaris -p 5000:5000 --env-file .env -v inventaris-data:/data inventaris-secure
