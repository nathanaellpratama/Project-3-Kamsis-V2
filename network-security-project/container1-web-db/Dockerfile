FROM ubuntu:20.04

LABEL maintainer="Network Security Lab"
LABEL description="Container 1 - Web Server (Nginx + PHP) + Database (MySQL)"

ENV DEBIAN_FRONTEND=noninteractive
ENV TZ=Asia/Jakarta

# ── Install Nginx, PHP, MySQL, Supervisor ──────────────────────
RUN apt-get update && apt-get install -y \
    nginx \
    php7.4-fpm \
    php7.4-mysql \
    php7.4-mbstring \
    php7.4-curl \
    php7.4-json \
    mysql-server \
    supervisor \
    curl \
    net-tools \
    iproute2 \
    && rm -rf /var/lib/apt/lists/*

# ── Configure MySQL ────────────────────────────────────────────
RUN mkdir -p /var/run/mysqld && \
    chown mysql:mysql /var/run/mysqld && \
    usermod -d /var/lib/mysql mysql

# ── Configure PHP-FPM ─────────────────────────────────────────
RUN sed -i 's/listen = \/run\/php\/php7.4-fpm.sock/listen = 127.0.0.1:9000/' \
    /etc/php/7.4/fpm/pool.d/www.conf

# ── Configure Nginx ────────────────────────────────────────────
COPY nginx/default.conf /etc/nginx/conf.d/default.conf
RUN rm -f /etc/nginx/sites-enabled/default

# ── Copy Supervisor config ─────────────────────────────────────
COPY supervisor/supervisord.conf /etc/supervisor/conf.d/supervisord.conf

# ── Copy web application ───────────────────────────────────────
COPY app/ /var/www/html/
RUN chown -R www-data:www-data /var/www/html && \
    chmod -R 755 /var/www/html

# ── Create log directories ─────────────────────────────────────
RUN mkdir -p /var/log/nginx /var/log/php /var/log/mysql

EXPOSE 80

CMD ["/usr/bin/supervisord", "-n", "-c", "/etc/supervisor/supervisord.conf"]
