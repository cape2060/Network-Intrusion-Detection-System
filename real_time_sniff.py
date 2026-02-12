#!/usr/bin/python3

from scapy.all import *
import joblib
from time import time,sleep
import pandas as pd
from datetime import datetime
import logging


class REAL_TIME_PACKET_SNIFF:
	def __init__(self):
		'''Initializing the model and other variable'''
		self.model = joblib.load('random_forest_model.pkl')
		self.scaler = joblib.load('scaler.pkl')
		self.label_mapping = joblib.load('attack_label.pkl')
		self.LOG_FILE = 'alert.log'
		self.FLOW_TIME = 5 #sec
		self.flows = {}
		logging.basicConfig(
			level = logging.DEBUG,
			format = '%(asctime)s -%(levelname)s - %(message)s'
			)
	
	def log_alert(self,msg):
		''' In this function 
		    write the alert in alert.log file
		'''
		try:
			with open(self.LOG_FILE,'a') as file:
				file.write(msg+'\n')
		except Exception as e:
			logging.error(f'Error occured: {e}')

	def get_flow_key(self,packet):
		'''
			This function extract the source ip,destination ip , protocol used 
			source port, and destination port . and return in the form of tuple.

		'''
		try:
			if not packet.haslayer(IP):
				return None
			src_ip = packet[IP].src
			dst_ip = packet[IP].dst
			protocol = packet[IP].proto
			src_port = 0
			dst_port = 0

			if packet.haslayer(TCP):
				src_port = packet[TCP].sport
				dst_port = packet[TCP].dport
			elif packet.haslayer(UDP):
				src_port = packet[UDP].sport
				dst_port = packet[UDP].dport
			return (src_ip,dst_ip,src_port,dst_port,protocol)
		except Exception as e:
			logging.error(f'Error occured: {e}')
			return None

	def reverse_attack_label(self,predection):
		''' This function maps the value pridected by the model with the decoded attack_type value

		'''
		try:
			attack = {v:k for k,v in self.label_mapping.items()}
			attack_type = attack[predection]
			return attack_type
		except Exception as e:
			logging.error(f"Error Occured: {e}")
			return None
	def process_flow(self,flow_key):
		'''This function takes the value from the flow_key and 
		   set the values to the corresponding feaature name and use 
		   the model to predict the attack type using the feature from 
		   which the model is trained and according to the attack type alert is shown
		'''
		try:
			flow = self.flows[flow_key]
			duration = flow['last_seen'] - flow['start_time']
			if duration == 0:
				duration = 1

			total_packets = flow['packet_count']
			total_bytes = flow['total_bytes']

			features = pd.DataFrame([{
				"Flow Duration" : duration,
				"Total Fwd Packets" :flow['fwd_packets'],
				"Total Backward Packets" : flow['bwd_packets'],
				"Total Length of Fwd Packets": flow['fwd_bytes'],
				"Total Length of Bwd Packets" : flow['bwd_bytes'],
				"Flow Bytes/s" : total_bytes / duration,
				"Flow Packets/s" : total_packets / duration,
				"SYN Flag Count" : flow['SYN'],
				"ACK Flag Count" : flow['ACK'],
				"RST Flag Count" : flow['RST'],
				"FIN Flag Count" : flow['FIN'],
				"PSH Flag Count" : flow['PSH'],
				"URG Flag Count" : flow['URG']
				}])
			scaled = self.scaler.transform(features)
			predection = self.model.predict(scaled)[0]
			attack_type = self.reverse_attack_label(predection)

			src_ip,dst_ip,src_port,dst_port,protocol = flow_key

			if attack_type != 'BENIGN':
				alert_msg = (f"[{datetime.now()}] ALERT: {attack_type} detected from "
	                     f"{src_ip} -> {dst_ip} | Src Port: {src_port}, Dst Port: {dst_port}")
				print(f"\033[31m{alert_msg}\033[0m")
				self.log_alert(alert_msg)
			else:
				print(f"\033[33m[{datetime.now()}] \033[32mnormal Traffic from \033[34m{src_ip} -> {dst_ip}\033[0m")

			del self.flows[flow_key]
		except Exception as e:
			logging.error(f"Error Occurred: {e}")

	def analyze_packet(self,packet):
		'''IN THIS FUNCTION THE TUPLE RETURN FROM THE get_flow_key function
		   is used as key and vales is also a dictionary whic contain the detail of the 
		   packets like is it forward packet or backward which flag is there etc.

		'''

		try:
			key = self.get_flow_key(packet)
			if key is None:
				return
			current_time = time()

			if key not in self.flows:
				self.flows[key] = {
	            "start_time": current_time,
	            "last_seen": current_time,
	            "packet_count": 0,
	            "total_bytes": 0,
	            "fwd_packets": 0,
	            "bwd_packets": 0,
	            "fwd_bytes": 0,
	            "bwd_bytes": 0,
	            "SYN":0,
	            "ACK":0,
	            "RST":0,
	            "FIN":0,
	            "PSH":0,
	            "URG":0,
	            "protocol": packet[IP].proto
	        }
			self.flows[key]['packet_count'] += 1
			self.flows[key]['total_bytes'] +=len(packet)

			src_ip = packet[IP].src
			if src_ip == key[0]:
				self.flows[key]['fwd_packets'] += 1
				self.flows[key]['fwd_bytes'] +=len(packet)
			else:
				self.flows[key]['bwd_packets'] += 1
				self.flows[key]['bwd_bytes'] += len(packet)
			if packet.haslayer(TCP):
				flags = packet[TCP].flags
				self.flows[key]['SYN'] += int(flags & 0x02 != 0)
				self.flows[key]['ACK'] += int(flags & 0x10 != 0)
				self.flows[key]['RST'] += int(flags & 0x04 != 0)
				self.flows[key]['FIN'] += int(flags & 0x01 != 0)
				self.flows[key]['PSH'] += int(flags & 0x08 != 0)
				self.flows[key]['URG'] += int(flags & 0x20 != 0)
			self.flows[key]['last_seen'] = current_time

			finished_flows = [k for k,v in self.flows.items() if current_time - v['last_seen'] > self.FLOW_TIME]

			for i in finished_flows:
				self.process_flow(i)
		except Exception as e:
			logging.error(f'Error Occurred: {e}')


def main():
	loop = ['[+] \033[31m Starting Real time Network Intrusion Detection System.\033[0m','[+] \033[31m Starting Real time Network Intrusion Detection System..\033[0m','[+] \033[31m Starting Real time Network Intrusion Detection System...\033[0m','[+] \033[31m Starting Real time Network Intrusion Detection System....\033[0m','[+] \033[31m Starting Real time Network Intrusion Detection System.....\033[0m']
	for i in loop:
		print(f'\r{i}',end ='',flush=True)
		sleep(0.5)
	rtps = REAL_TIME_PACKET_SNIFF()
	sniff(prn=rtps.analyze_packet,store=False)


if __name__ == "__main__":
	main()