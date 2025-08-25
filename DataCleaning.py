#import necessary libraries.

import pandas as pd
import numpy as np
import json
import pprint  # to create human readable format.
from collections import Counter
import geoip2.database
from sklearn.preprocessing import LabelEncoder # type: ignore
from collections import Counter


# Load your list of log entries, please enter your directory where the log file are stored. Copy and paste the directory if working in WindowOS
with open("") as file:
    logs = [json.loads(line) for line in file]

print(f"Total records: {len(logs)}") #calculating the complete raw logs lenght

#Build a conection from session_id → duration using the common field as "sessionID". So we can eliminate eventId of session.closed.
session_durations = {}

for entry in logs:
    if entry.get("eventid") == "cowrie.session.closed":
        session_id = entry.get("session")
        duration = entry.get("duration")
        if session_id and duration:
            session_durations[session_id] = duration

# Enrich eventId of session.connect entries with duration
for entry in logs:
    if entry.get("eventid") == "cowrie.session.connect":
        session_id = entry.get("session")
        if session_id in session_durations:
            entry["duration"] = session_durations[session_id]


#only filter the results that is combine with the duration. For test print and check the filtered entry
filter_sessions = [entry for entry in logs if entry.get("eventid") == "cowrie.session.connect"]



##### This is to enrich the dataset with geolocation for IP mapping ####
# Used to the GeoLite2 database

reader = geoip2.database.Reader("C:/Users/shara/OneDrive/Desktop/Personal Docs/EECS 4480/GeoLite2-City.mmdb")

# Enrich SSH logs with city and country from src_ip field
for entry in filter_sessions:
    ip = entry.get("src_ip")
    try:
        response = reader.city(ip)
        city = response.city.name or "Unknown"
        country = response.country.name or "Unknown"
        entry["city"] = city
        entry["country"] = country
    except:
        entry["city"] = "Unknown"
        entry["country"] = "Unknown"


# closing the reader
reader.close()

# Create an empty dictionary to store login attempts by session field
login_attempts = {}

# Go through all logs and collect usernames and passwords by session field
for entry in logs:
    if ((entry.get("eventid") == "cowrie.login.failed")):
        session = entry.get("session")
        username = entry.get("username")
        password = entry.get("password")

        # If session not in dictionary, create an empty list
        if session not in login_attempts:
            login_attempts[session] = {
                "usernames": [],
                "passwords": []
            }

        # Add the username and password to the session entry
        login_attempts[session]["usernames"].append(username)
        login_attempts[session]["passwords"].append(password)

# Add the username and password attempts to session.connect eventId
for entry in logs:
    if entry.get("eventid") == "cowrie.session.connect":
        session = entry.get("session")
        if session in login_attempts:
            entry["usernames"] = login_attempts[session]["usernames"]
            entry["passwords"] = login_attempts[session]["passwords"]

# Step 3: Filter only the enriched session.connect logs

enriched_sessions = []
for entry in logs:
    if entry.get("eventid") == "cowrie.session.connect" and "usernames" in entry:
        enriched_sessions.append(entry)





##### Adding Command Counter to eventID of Encrichedsessions ##########


# Step 1: Count commands per session
command_counts = Counter()

for entry in logs:
    if entry.get("eventid") == "cowrie.command.input":
        session = entry.get("session")
        command_counts[session] += 1

# Step 2: Add 'num_commands' field to each enriched session
for session in enriched_sessions:
    session_id = session.get("session")
    session["num_commands"] = command_counts.get(session_id, 0)  # 0 if no commands




#Final log file with enrcihed eventId of session.connect with duration,  geolocation, commandsEntered, and username and passwords attempted.
pprint.pprint(enriched_sessions[:1])

#Calculating lenght of enriched log file 
print(f"Total records: {len(enriched_sessions)}")

