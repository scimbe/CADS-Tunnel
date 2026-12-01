FROM python:3.12-slim
COPY spur.py /spur.py
EXPOSE 8099
CMD ["python","-u","/spur.py"]
