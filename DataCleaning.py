#import necessary libraries

import pandas as pd
import numpy as np
import json
import pprint  # to create human readable format.
from collections import Counter
import geoip2.database
from sklearn.preprocessing import LabelEncoder # type: ignore
from collections import Counter




# Loading the final combined log raw JSOn log file
with open("C:/Users/shara/OneDrive/Desktop/Personal Docs/EECS 4480/Cowrie_Final_Data.json") as file:
    logs = [json.loads(line) for line in file]

print(f"Total records: {len(logs)}") #calculating the total lenght.

# Build a connection from session_id to duration, this is so we can link the duration to session.connect eventId 
session_durations = {}

for entry in logs:
    if entry.get("eventid") == "cowrie.session.closed":
        session_id = entry.get("session")
        duration = entry.get("duration")
        if session_id and duration:
            session_durations[session_id] = duration

# add the durtion session.connect list, so we can eliminate sesion.close
for entry in logs:
    if entry.get("eventid") == "cowrie.session.connect":
        session_id = entry.get("session")
        if session_id in session_durations:
            entry["duration"] = session_durations[session_id]


#only filter the results that is combine with the duration. Test print out to check the filtered entry
filter_sessions = [entry for entry in logs if entry.get("eventid") == "cowrie.session.connect"]

#Load the GeoLite2 database, this is to enrich the log entry with location data.
reader = geoip2.database.Reader("C:/Users/shara/OneDrive/Desktop/Personal Docs/EECS 4480/GeoLite2-City.mmdb")

#Enrich logs with city and country from src_ip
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

#Close DB after finish reading
reader.close()

#Create an empty dictionary to store login attempts by session field
login_attempts = {}

#Go through all raw logs and collect usernames and passwords by session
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

#Add the username and password attempts to session.connect entries
for entry in logs:
    if entry.get("eventid") == "cowrie.session.connect":
        session = entry.get("session")
        if session in login_attempts:
            entry["usernames"] = login_attempts[session]["usernames"]
            entry["passwords"] = login_attempts[session]["passwords"]

#Filter only the enriched session.connect logs

enriched_sessions = []
for entry in logs:
    if entry.get("eventid") == "cowrie.session.connect" and "usernames" in entry:
        enriched_sessions.append(entry)



#Count commands per session if the attacker entered at all
command_counts = Counter()

for entry in logs:
    if entry.get("eventid") == "cowrie.command.input":
        session = entry.get("session")
        command_counts[session] += 1

#'num_commands' field to each enriched session
for session in enriched_sessions:
    session_id = session.get("session")
    session["num_commands"] = command_counts.get(session_id, 0)  # enter 0 if no commands if no commands were entered



pprint.pprint(enriched_sessions[:1])
# Replace this with your list of enriched entries

print(f"Total records: {len(enriched_sessions)}")


#_____________Next Step______________
#Convert to PD datafrome. 

'''
import pandas as pd

# Convert enriched_sessions to DataFrame
df = pd.DataFrame(enriched_sessions)

# Flatten usernames and passwords into comma-separated strings
df['usernames'] = df['usernames'].apply(lambda x: ', '.join(x) if isinstance(x, list) else '')
df['passwords'] = df['passwords'].apply(lambda x: ', '.join(x) if isinstance(x, list) else '')

# Select the most useful columns for manual labeling or analysis
export_cols = [
    'session',        # Session ID
    'timestamp',      # First connect time
    'src_ip',         # Attacker IP
    'country',        # Country from GeoIP
    'city',           # City from GeoIP
    'duration',       # Session duration
    'num_commands',   # Number of commands executed
    'usernames',      # All attempted usernames
    'passwords'       # All attempted passwords
]

# Export to CSV
df[export_cols].to_csv("C:/Users/shara/OneDrive/Desktop/Personal Docs/EECS 4480/enriched_sessions.csv", index=False)

print("enriched_sessions.csv file created successfully!") #For testing
'''


'''
########################################################################
# For splitting the data points
########################################################################

# Load your full enriched dataset
df = pd.read_csv("C:/Users/shara/OneDrive/Desktop/Personal Docs/EECS 4480/enriched_sessions_scores.csv")

# Total number of rows
total = len(df)

# Calculate split sizes
train_end = int(total * 0.6) #60 % train
val_end = int(total * 0.8) #20 % Val and Test

# Create split_type column
df['split_type'] = ''
df.loc[:train_end - 1, 'split_type'] = 'train'
df.loc[train_end:val_end - 1, 'split_type'] = 'val'
df.loc[val_end:, 'split_type'] = 'test'

# Save it to a new CSV
df.to_csv("C:/Users/shara/OneDrive/Desktop/Personal Docs/EECS 4480/enriched_logs_with_split.csv", index=False)

print("Split assigned correctly")
'''


