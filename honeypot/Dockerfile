
#chroot honeypot method

FROM alpine:latest

# 1. Įdiegiame pagrindinius įrankius pagrindinėje sistemoje
RUN apk update && \
    apk add --no-cache openssh squashfs-tools dcron

RUN ssh-keygen -A
COPY sshd_config /etc/ssh/sshd_config

# Nustatome root slaptažodį pagrindinėje sistemoje (užpuolikas jungsis su šiuo: 12345)
RUN echo "root:12345" | chpasswd

# ==============================================================
# TIKRO DISTRIBUCIJOS SANDBOX'O KONSTRAVIMAS
# ==============================================================
# Sukuriame visus reikiamus aplankus
RUN mkdir -p /jail/dev /jail/etc/apk /app/shared_logs /jail/tmp /jail/proc /jail/root

# Suteikiame /tmp aplankui specialias teises (būtina virusams ir skriptams)
RUN chmod 1777 /jail/tmp

# Nukopijuojame repozitorijų sąrašą ir raktus į kalėjimą
RUN cp /etc/apk/repositories /jail/etc/apk/ && \
    cp -r /etc/apk/keys /jail/etc/apk/

# 2. Įdiegiame PILNĄ Alpine operacinę sistemą į kalėjimą (/jail)
RUN apk add --root /jail --initdb --no-cache alpine-base bash nano curl

# 3. IŠTAISYTA: Ištriname netikrus failus, kuriuos ką tik sukūrė alpine-base, 
# ir nukopijuojame tikrus virtualius įrenginius iš pagrindinės sistemos
RUN rm -f /jail/dev/null /jail/dev/zero /jail/dev/urandom && \
    cp -a /dev/null /jail/dev/null && \
    cp -a /dev/zero /jail/dev/zero && \
    cp -a /dev/urandom /jail/dev/urandom

# 4. Nukopijuojame tinklo nustatymus, kad kalėjime veiktų internetas
RUN cp /etc/resolv.conf /jail/etc/resolv.conf

# 5. Sinchronizuojame vartotojų duomenis
RUN cp /etc/passwd /jail/etc/passwd && \
    cp /etc/group /jail/etc/group

# Užtikriname chroot ir root aplanko saugumą
RUN chown root:root /jail && chmod 755 /jail
RUN chown root:root /jail/root && chmod 700 /jail/root

# ==============================================================
# FONO PROCESŲ PALEIDIMAS
# ==============================================================
COPY pack_logs.sh /app/
COPY start.sh /app/
RUN chmod +x /app/pack_logs.sh /app/start.sh

# SquashFS pakavimas kas minutę
RUN echo "* * * * * /app/pack_logs.sh" > /etc/crontabs/root

EXPOSE 2222
CMD ["/app/start.sh"]