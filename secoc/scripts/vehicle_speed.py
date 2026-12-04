#!/usr/bin/env python3
"""Print the CARLA vehicle's speed and hand-brake state once per second — proves the
physics of the headless demo without needing the camera.

Usage: python3 secoc/scripts/vehicle_speed.py   (with the CARLA server running)
"""
import math
import time

import carla

HOST = "localhost"
PORT = 2000


def main() -> None:
    client = carla.Client(HOST, PORT)
    client.set_timeout(10.0)
    world = client.get_world()
    print("vehicle speed (Ctrl+C to exit):")
    while True:
        actors = world.get_actors().filter("vehicle.*")
        if actors:
            vel = actors[0].get_velocity()
            ctrl = actors[0].get_control()
            kmh = 3.6 * math.sqrt(vel.x * vel.x + vel.y * vel.y + vel.z * vel.z)
            print(f"v={kmh:5.1f} km/h  hand_brake={ctrl.hand_brake}  throttle={ctrl.throttle:.2f}")
        else:
            print("(no vehicle in the world yet)")
        time.sleep(1)


if __name__ == "__main__":
    main()
