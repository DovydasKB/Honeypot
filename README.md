# Honeypot
Honeypot
Atsisiuntus archyvą jį reikia išarchyvuoti, pasileisti Docker ir paleisti konsolėje arba Visual Studio Code terminale komandą (komandas leisti išarchyvuotame aplankale): docker compose up -d  arba docker compose up -d --build 
Paleidus konteinerius yra du keliai:
1.	Užpuoliko kelias.
   
    a.	Į konsolę įvedama komanda: ssh -p 8222 root@127.0.0.1
  	
    b.	Tris kartus bandomos slaptažodžių kombinacijos.
  	
    c.	Sesija atmetama.
  	
    d.	Dar kartą įvedama a) punkte nurodoma komanda ir dar kartą bandoma kombinacija.
  	
    e.	Atsidaro ssh aplinka ir galima vykdyti atakas.
  	

3.	Sistemos tikrintojo kelias.
   
    a.	Atidaroma vartotojo sąsaja per nuorodą http://localhost:8000/
  	
    b.	Tikrinami sesijų logai, juos galima ir ištrinti.
