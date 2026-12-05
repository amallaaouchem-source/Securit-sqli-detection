FROM php:8.3-apache

RUN docker-php-ext-install pdo_mysql

ARG APP_DIR
COPY common/ /var/www/lab-common/
COPY ${APP_DIR}/ /var/www/html/
COPY common/style.css /var/www/html/style.css

RUN mkdir -p /var/log/app \
  && chown -R www-data:www-data /var/www/html /var/www/lab-common /var/log/app
