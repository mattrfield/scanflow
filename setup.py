from setuptools import setup, find_packages

setup(
    name="scanflow",
    version="1.0.0",
    description="A beginner-friendly, colorful network scanner",
    python_requires=">=3.10",
    packages=find_packages(),
    py_modules=["scanflow"],
    install_requires=[
        "rich>=13.7.0",
        "scapy>=2.5.0",
        "click>=8.1.0",
    ],
    entry_points={
        "console_scripts": [
            "scanflow=scanflow:main",
        ],
    },
)
